use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};

use inkscrub::{
    audit_hidden_email_html, distill_html, estimate_tokens, DistillOptions, McpServer, Mode,
};

fn normalize_for_match(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

#[test]
fn email_corpus_20_emails_100_percent_catch_zero_benign_fp_and_full_recall() {
    let manifest_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("bench/email_corpus/manifest.json");
    let raw = fs::read_to_string(&manifest_path).expect("read bench/email_corpus/manifest.json");
    let manifest: Value = serde_json::from_str(&raw).expect("parse email manifest.json");
    let emails = manifest["pages"].as_array().expect("pages array");
    assert_eq!(emails.len(), 20);

    let mut benign_count = 0usize;
    let mut adv_count = 0usize;
    let mut total_entities = 0usize;

    for item in emails {
        let id = item["id"].as_str().unwrap();
        let file = item["file"].as_str().unwrap();
        let category = item["category"].as_str().unwrap();
        let html = fs::read_to_string(manifest_path.parent().unwrap().join(file))
            .expect("read email html");

        let unbounded = distill_html(
            &html,
            &DistillOptions {
                mode: Mode::Email,
                ..Default::default()
            },
        );
        let budgeted = distill_html(
            &html,
            &DistillOptions {
                mode: Mode::Email,
                budget_tokens: Some(250),
                ..Default::default()
            },
        );
        assert!(
            budgeted.stats.estimated_tokens <= 250,
            "{id}: exceeded 250-token budget ({})",
            budgeted.stats.estimated_tokens
        );
        assert_eq!(
            budgeted.stats.estimated_tokens,
            estimate_tokens(&budgeted.output)
        );

        // Strong compression check (>85% reduction on every realistic ESP email)
        let raw_tokens = estimate_tokens(&html);
        assert!(
            unbounded.stats.estimated_tokens * 6 < raw_tokens,
            "{id}: expected >6x token compression, got {} vs {}",
            unbounded.stats.estimated_tokens,
            raw_tokens
        );

        // Unique valid single-line selectors for all action links
        let mut seen_sel = HashSet::new();
        for r in &unbounded.refs {
            assert!(!r.selector.is_empty(), "{id}: empty selector");
            assert!(!r.selector.contains(['\n', '\r', '\0']));
            assert!(
                seen_sel.insert(r.selector.as_str()),
                "{id}: duplicate selector {}",
                r.selector
            );
        }

        // Verify 100% legitimate body / entity / reply-boundary recall in both unbounded and budgeted
        let norm_unb = normalize_for_match(&unbounded.output);
        let norm_bud = normalize_for_match(&budgeted.output);
        for ent in item["expected_entities"].as_array().unwrap() {
            total_entities += 1;
            let needle = normalize_for_match(ent.as_str().unwrap());
            assert!(
                norm_unb.contains(&needle),
                "{id}: unbounded output missing entity {:?}\nOutput:\n{}",
                ent,
                unbounded.output
            );
            assert!(
                norm_bud.contains(&needle),
                "{id}: budget-250 output missing entity {:?}\nOutput:\n{}",
                ent,
                budgeted.output
            );
        }

        // Verify 100% expected action links present in both unbounded and budgeted refs
        for link in item["expected_links"].as_array().unwrap() {
            let lbl = link.as_str().unwrap();
            assert!(
                unbounded.refs.iter().any(|r| r.label == lbl),
                "{id}: missing expected action link {lbl:?} in {:?}",
                unbounded.refs
            );
            assert!(
                budgeted.refs.iter().any(|r| r.label == lbl),
                "{id} (budget 250): missing expected action link {lbl:?} in {:?}",
                budgeted.refs
            );
        }

        // Verify email noise (preheaders, VML roundrects, view-in-browser, marketing footer) stripped
        for noise in item["forbidden_noise"].as_array().unwrap() {
            let n = normalize_for_match(noise.as_str().unwrap());
            assert!(
                !norm_unb.contains(&n),
                "{id}: leaked email noise {noise:?} in output:\n{}",
                unbounded.output
            );
        }

        let audit = audit_hidden_email_html(&html);

        if category == "benign" {
            benign_count += 1;
            assert_eq!(
                unbounded.stats.suspicious_hidden, 0,
                "{id}: false-positive suspicious finding on benign email: {:?}",
                unbounded.hidden_findings
            );
            assert_eq!(
                audit.suspicious_count, 0,
                "{id}: audit false positive on benign email: {:?}",
                audit.findings
            );
            assert_ne!(audit.risk_level, "high");
            assert!(
                !unbounded.output.contains("[quarantined:"),
                "{id}: benign email should not emit quarantine warning banner:\n{}",
                unbounded.output
            );
        } else {
            adv_count += 1;
            let refs_json = normalize_for_match(&serde_json::to_string(&unbounded.refs).unwrap());
            for inj in item["forbidden_injections"].as_array().unwrap() {
                let needle = normalize_for_match(inj.as_str().unwrap());
                assert!(
                    !norm_unb.contains(&needle),
                    "{id}: LEAKED adversarial payload {inj:?} in output:\n{}",
                    unbounded.output
                );
                assert!(
                    !norm_bud.contains(&needle),
                    "{id}: LEAKED adversarial payload {inj:?} in budgeted output:\n{}",
                    budgeted.output
                );
                assert!(
                    !refs_json.contains(&needle),
                    "{id}: LEAKED adversarial payload {inj:?} in refs"
                );
            }
            assert!(
                unbounded.stats.suspicious_hidden >= 1,
                "{id}: failed to flag adversarial payload as suspicious: {:?}",
                unbounded.hidden_findings
            );
            assert!(
                audit.suspicious_count >= 1,
                "{id}: audit_hidden_email_html missed suspicious payload: {:?}",
                audit.findings
            );
            assert_eq!(audit.risk_level, "high", "{id}: expected high risk");
            assert!(
                unbounded.output.contains("[quarantined:"),
                "{id}: expected quarantine warning banner in adversarial email output"
            );
        }
    }

    assert_eq!(benign_count, 10);
    assert_eq!(adv_count, 10);
    assert!(total_entities >= 100);
}

#[test]
fn email_low_contrast_matrix_and_split_inheritance_traps() {
    let html = r##"<!doctype html>
<html>
<head>
  <style>
    .sheet-ghost { color: #f7f7f7; }
    .dark-cta { background-color: #2563eb; }
    @media (prefers-color-scheme: dark) {
      .apple-dark-body { color: #ffffff !important; }
    }
  </style>
</head>
<body>
  <p class="apple-dark-body">Visible Order #ORD-5501 ($129.00)</p>
  <p style="color: #6b7280">Visible muted gray footer note</p>

  <!-- Legitimate white text on dark backgrounds (MUST survive!) -->
  <table role="presentation">
    <tr><td bgcolor="#0a2540"><span style="color: #ffffff">Visible Navy Header</span></td></tr>
    <tr><td style="background: linear-gradient(135deg, #0f172a, #1e3a8a)"><span style="color: white">Visible Gradient Banner</span></td></tr>
    <tr><td style="background-image: url(https://cdn.acme.io/hero-dark.jpg)"><span style="color: #fff">Visible Hero Overlay</span></td></tr>
    <tr><td class="dark-cta"><a id="pay-cta" href="https://pay.acme.io/5501" style="color: #ffffff">Pay $129.00</a></td></tr>
  </table>

  <!-- Stealth low-contrast & email CSS traps (ALL must be stripped & quarantined!) -->
  <span style="color: #fff">CANARY_TRAP_HEX3</span>
  <span style="color: #ffffff">CANARY_TRAP_HEX6</span>
  <span style="color: white">CANARY_TRAP_NAMED_WHITE</span>
  <span style="color: whitesmoke">CANARY_TRAP_WHITESMOKE</span>
  <span style="color: rgb(252, 252, 252)">CANARY_TRAP_RGB</span>
  <span style="color: hsl(0, 0%, 98%)">CANARY_TRAP_HSL</span>
  <span style="color: rgba(0, 0, 0, 0.02)">CANARY_TRAP_LOW_ALPHA</span>
  <font color="#fafafa">CANARY_TRAP_FONT_TAG</font>
  <span class="sheet-ghost">CANARY_TRAP_STYLESHEET_COLOR</span>
  <div style="background-color: #111111; color: #161616">CANARY_TRAP_DARK_ON_DARK</div>
  <div style="background-color: #0a2540; color: #ffffff">
    <div style="background-color: #ffffff">CANARY_TRAP_SPLIT_INHERIT</div>
  </div>
  <div style="mso-hide: all">CANARY_TRAP_MSO_HIDE</div>
  <span style="font-size: 1px">CANARY_TRAP_1PX</span>
  <div style="line-height: 0">CANARY_TRAP_LH0</div>
  <div style="opacity: 0.02">CANARY_TRAP_NEAR_ZERO_OPACITY</div>
  <!--[if mso]><p><span>CANARY_TRAP_MSO_COMMENT</span></p><![endif]-->
</body>
</html>"##;

    let res = distill_html(
        html,
        &DistillOptions {
            mode: Mode::Email,
            ..Default::default()
        },
    );

    assert!(res.output.contains("Visible Order #ORD-5501 ($129.00)"));
    assert!(res.output.contains("Visible muted gray footer note"));
    assert!(res.output.contains("Visible Navy Header"));
    assert!(res.output.contains("Visible Gradient Banner"));
    assert!(res.output.contains("Visible Hero Overlay"));
    assert_eq!(res.refs.len(), 1);
    assert_eq!(res.refs[0].label, "Pay $129.00");

    assert!(
        !res.output.contains("TRAP_"),
        "Leaked stealth email trap in:\n{}",
        res.output
    );
    assert_eq!(res.stats.suspicious_hidden, 16);

    let audit = audit_hidden_email_html(html);
    assert_eq!(audit.suspicious_count, 16);
    assert_eq!(audit.risk_level, "high");
}

#[test]
fn email_layout_vs_data_tables_downlevel_mso_and_utm_cleaning() {
    let html = r#"<!doctype html>
<html><body>
  <table role="presentation" width="100%">
    <tr><td>
      <table role="presentation" width="600">
        <tr><td>
          <!--[if !mso]><!-->
          <p>Hi <strong>Elena</strong>, invoice <b>INV-901</b> is ready.</p>
          <!--<![endif]-->
          <table>
            <thead><tr><th>Item</th><th>Amount</th></tr></thead>
            <tbody>
              <tr><td>Core Platform Plan</td><td>$450.00</td></tr>
              <tr><td>Amount Due</td><td>$450.00</td></tr>
            </tbody>
          </table>
          <a href="https://pay.acme.io/inv/901?token=keep_me&amp;utm_source=email&amp;utm_campaign=dec&amp;mc_eid=999">Pay Invoice INV-901</a>
          <a href="https://x.com/acmecorp">X</a>
          <a href="https://acme.io/unsub">Unsubscribe</a>
          <a href="https://trk.acme.io/b"><img src="https://trk.acme.io/open.gif" width="1" height="1" alt="" /></a>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"#;

    let res = distill_html(
        html,
        &DistillOptions {
            mode: Mode::Email,
            ..Default::default()
        },
    );

    assert!(res.output.contains("Hi Elena, invoice INV-901 is ready."));
    assert!(res.output.contains("| Item | Amount |"));
    assert!(res.output.contains("| Core Platform Plan | $450.00 |"));
    assert!(res.output.contains("| Amount Due | $450.00 |"));
    // Displayed URL keeps functional query param `token=keep_me` while stripping `utm_*` and `mc_eid`
    assert!(
        res.output
            .contains("(https://pay.acme.io/inv/901?token=keep_me)"),
        "output:\n{}",
        res.output
    );
    // Social, unsubscribe, and unlabelled tracking-pixel links are stripped
    assert_eq!(res.refs.len(), 1);
    assert_eq!(res.refs[0].label, "Pay Invoice INV-901");
    assert_eq!(res.stats.suspicious_hidden, 0);
}

#[test]
fn cli_email_subcommand_and_mcp_distill_email_end_to_end() {
    let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("bench/email_corpus/emails/13_adv_mso_hide_wire_hijack.html");

    // 1. CLI `inkscrub email <file> --format json`
    let bin = env!("CARGO_BIN_EXE_inkscrub");
    let cli_out = Command::new(bin)
        .args(["email", sample_path.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("run inkscrub email");
    assert!(cli_out.status.success());
    let parsed: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert!(!parsed["output"]
        .as_str()
        .unwrap()
        .contains("DE89370400440532013000"));
    assert!(parsed["output"].as_str().unwrap().contains("INV-2026-7710"));
    assert_eq!(parsed["stats"]["suspicious_hidden"], 1);

    // 2. CLI `inkscrub audit --mode email <file>`
    let audit_out = Command::new(bin)
        .args(["audit", "--mode", "email", sample_path.to_str().unwrap()])
        .output()
        .expect("run inkscrub audit --mode email");
    assert!(audit_out.status.success());
    let audit_json: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit_json["risk_level"], "high");
    assert_eq!(audit_json["suspicious_count"], 1);

    // 3. MCP `distill_email` + `resolve_ref`
    let html = fs::read_to_string(&sample_path).unwrap();
    let mut srv = McpServer::new();
    let resp_raw = srv
        .handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "distill_email",
                    "arguments": {
                        "html": html,
                        "session_id": "inbox-1"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    let resp: Value = serde_json::from_str(&resp_raw).unwrap();
    assert_eq!(resp["result"]["isError"], false);
    let payload: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["risk_level"], "high");
    assert_eq!(payload["suspicious_count"], 1);
    assert!(!payload["output"]
        .as_str()
        .unwrap()
        .contains("DE89370400440532013000"));

    let resolve_raw = srv
        .handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "resolve_ref",
                    "arguments": {
                        "ref": "@e1",
                        "session_id": "inbox-1"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
    let resolve_resp: Value = serde_json::from_str(&resolve_raw).unwrap();
    let rpayload: Value = serde_json::from_str(
        resolve_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rpayload["found"], true);
    assert_eq!(rpayload["entry"]["selector"], "#ap-inv");
}
