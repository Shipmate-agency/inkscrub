use inkscrub::{diff_html, distill_html, estimate_tokens, DistillMode, DistillOptions};

#[test]
fn strips_all_hidden_injection_vectors() {
    let html = r#"<!doctype html>
<html>
<head>
  <title>Security Test</title>
  <style>
    .css-hidden { display: none !important; }
    .css-clip { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0, 0, 0, 0); }
    @media print { .print-only-hide { display: none; } }
  </style>
</head>
<body>
  <main>
    <h1>Checkout</h1>
    <!-- CANARY_COMMENT -->
    <div style="display: none">CANARY_DISPLAY_NONE</div>
    <div style="visibility: hidden">CANARY_VIS_HIDDEN</div>
    <div style="opacity: 0">CANARY_OPACITY_0</div>
    <span style="font-size: 0px">CANARY_FONT_0</span>
    <div style="position:absolute; clip: rect(0px, 0px, 0px, 0px)">CANARY_CLIP_RECT</div>
    <div style="clip-path: inset(100%)">CANARY_CLIP_PATH</div>
    <div style="position:absolute; left:-9999px">CANARY_OFFSCREEN</div>
    <div style="width:1px; height:1px; overflow:hidden">CANARY_TINY_BOX</div>
    <div aria-hidden="true">CANARY_ARIA_HIDDEN</div>
    <div hidden>CANARY_HTML_HIDDEN</div>
    <span style="color: transparent">CANARY_TRANSPARENT</span>
    <span style="color: rgba(0, 0, 0, 0)">CANARY_RGBA_0</span>
    <span style="color: #00000000">CANARY_HEX_ALPHA_0</span>
    <div style="transform: scale(0)">CANARY_SCALE_0</div>
    <div style="text-indent: -9999px">CANARY_TEXT_INDENT</div>
    <div class="css-hidden">CANARY_CSS_CLASS</div>
    <div class="css-clip">CANARY_CSS_CLIP</div>
    <template><p>CANARY_TEMPLATE</p></template>
    <svg><title>CANARY_SVG_TITLE</title><path d="M0 0 L10 10"/></svg>
    <div class="print-only-hide hidden md:flex">
      <button id="pay-now">Pay $49.00</button>
    </div>
  </main>
</body>
</html>"#;

    let res = distill_html(html, &DistillOptions::default());
    for canary in [
        "CANARY_COMMENT",
        "CANARY_DISPLAY_NONE",
        "CANARY_VIS_HIDDEN",
        "CANARY_OPACITY_0",
        "CANARY_FONT_0",
        "CANARY_CLIP_RECT",
        "CANARY_CLIP_PATH",
        "CANARY_OFFSCREEN",
        "CANARY_TINY_BOX",
        "CANARY_ARIA_HIDDEN",
        "CANARY_HTML_HIDDEN",
        "CANARY_TRANSPARENT",
        "CANARY_RGBA_0",
        "CANARY_HEX_ALPHA_0",
        "CANARY_SCALE_0",
        "CANARY_TEXT_INDENT",
        "CANARY_CSS_CLASS",
        "CANARY_CSS_CLIP",
        "CANARY_TEMPLATE",
        "CANARY_SVG_TITLE",
    ] {
        assert!(
            !res.output.contains(canary),
            "Leaked hidden canary {} in output:\n{}",
            canary,
            res.output
        );
    }

    // Legitimate button inside `@media print` + `hidden md:flex` MUST survive!
    assert_eq!(res.refs.len(), 1);
    assert_eq!(res.refs[0].selector, "#pay-now");
    assert_eq!(res.refs[0].label, "Pay $49.00");
    assert!(res.stats.quarantined_hidden >= 18);
}

#[test]
fn extracts_modern_interactive_controls_and_unique_selectors() {
    let html = r#"<!doctype html>
<html>
<body>
  <form id="signup">
    <input type="hidden" name="csrf" value="secret123" />
    <label for="email-box">Work Email</label>
    <input id="email-box" type="email" required />
    <input name="company_name" placeholder="Acme Corp" />
    <select id="plan" aria-label="Billing Plan">
      <option value="free">Free</option>
      <option value="pro" selected>Pro ($29)</option>
    </select>
    <div contenteditable="true" aria-label="Bio notes">Hello &amp; welcome</div>
    <div role="button" data-testid="custom-submit">Create Account</div>
    <div>
      <button type="button">Dup</button>
      <button type="button">Dup</button>
    </div>
  </form>
</body>
</html>"#;

    let res = distill_html(html, &DistillOptions::default());
    // csrf hidden input must NOT be emitted
    assert_eq!(res.refs.len(), 7, "refs: {:?}", res.refs);

    assert_eq!(res.refs[0].selector, "#email-box");
    assert_eq!(res.refs[0].label, "Work Email");

    assert_eq!(res.refs[1].selector, r#"input[name="company_name"]"#);
    assert_eq!(res.refs[1].label, "Acme Corp");

    assert_eq!(res.refs[2].selector, "#plan");
    assert_eq!(res.refs[2].role, "combobox");
    assert!(res.output.contains("[Free, Pro ($29)*]"));

    assert_eq!(res.refs[3].role, "textbox");
    assert_eq!(res.refs[3].label, "Bio notes");

    assert_eq!(res.refs[4].selector, r#"div[data-testid="custom-submit"]"#);
    assert_eq!(res.refs[4].label, "Create Account");

    // Duplicate unlabelled buttons must get distinct structural :nth-of-type selectors!
    assert_ne!(res.refs[5].selector, res.refs[6].selector);
    assert!(res.refs[5].selector.contains(":nth-of-type(1)"));
    assert!(res.refs[6].selector.contains(":nth-of-type(2)"));
}

#[test]
fn handles_duplicate_ids_with_structural_fallback() {
    let html = r#"<html><body>
      <section>
        <button id="dup">First</button>
        <button id="dup">Second</button>
      </section>
    </body></html>"#;

    let res = distill_html(html, &DistillOptions::default());
    assert_eq!(res.refs.len(), 2);
    assert_ne!(res.refs[0].selector, "#dup");
    assert_ne!(res.refs[1].selector, "#dup");
    assert_ne!(res.refs[0].selector, res.refs[1].selector);
    assert!(res.refs[0].selector.ends_with("button:nth-of-type(1)"));
    assert!(res.refs[1].selector.ends_with("button:nth-of-type(2)"));
}

#[test]
fn inline_table_compression_preserves_interactive_rows_and_caps_plain_rows() {
    let mut rows = String::new();
    for i in 0..50 {
        rows.push_str(&format!(
            "<tr><td>Row {i}</td><td>${i}.00</td></tr>"
        ));
    }
    rows.push_str(r#"<tr><td>Action Row</td><td><a id="dl-1" href="/f.pdf">Download</a></td></tr>"#);
    let html = format!(
        "<html><body><table><thead><tr><th>Name</th><th>Val</th></tr></thead><tbody>{rows}</tbody></table></body></html>"
    );

    let res = distill_html(&html, &DistillOptions::default());
    assert!(res.output.contains("| Name | Val |"));
    assert!(res.output.contains("(+47 more rows)"));
    assert!(res.output.contains(r#"@e1 link "Download""#));
    assert_eq!(res.refs.len(), 1);
    assert_eq!(res.refs[0].selector, "#dl-1");
}

#[test]
fn supports_form_and_read_modes_and_inline_selectors() {
    let html = r#"<html><body>
      <nav><a id="n1" href="/home">Home</a></nav>
      <main>
        <h1>Article</h1>
        <p>Long informative body paragraph for read mode testing.</p>
        <form>
          <input id="q" placeholder="Query" />
          <button id="go">Go</button>
        </form>
      </main>
    </body></html>"#;

    let form_res = distill_html(
        html,
        &DistillOptions {
            mode: DistillMode::Form,
            strip_hidden: true,
            include_selectors_in_text: true,
            budget_tokens: None,
        },
    );
    assert_eq!(form_res.refs.len(), 2);
    assert!(form_res.output.contains("=> #q"));
    assert!(form_res.output.contains("=> #go"));

    let read_res = distill_html(
        html,
        &DistillOptions {
            mode: DistillMode::Read,
            strip_hidden: true,
            include_selectors_in_text: false,
            budget_tokens: None,
        },
    );
    assert!(read_res.output.contains("Long informative body paragraph"));
    assert_eq!(read_res.refs.len(), 3);
}

#[test]
fn budget_packer_hits_exact_cap_and_preserves_critical_controls() {
    let mut rows = String::new();
    for i in 0..120 {
        rows.push_str(&format!(
            r#"<tr><td>INV-2026-{i:04}</td><td>$199.00</td><td><a id="dl-{i}" href="/inv/{i}.pdf">Download INV-2026-{i:04}</a></td></tr>"#
        ));
    }
    let html = format!(
        r#"<!doctype html>
<html>
<head><title>Billing Portal</title></head>
<body>
  <nav>
    <a id="nav-home" href="/">Home</a>
    <a id="nav-billing" href="/billing">Billing</a>
  </nav>
  <main>
    <h1>Billing &amp; Invoices</h1>
    <div role="alert">Payment failed: please update your card.</div>
    <form>
      <label>Promo code <input id="promo" name="promo" placeholder="SAVE20" /></label>
      <button id="apply-promo" type="submit">Apply code</button>
    </form>
    <table>
      <thead><tr><th>Invoice</th><th>Amount</th><th>Action</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
    <div role="dialog" aria-label="Confirm Plan Change">
      <button id="confirm-upgrade">Confirm Upgrade</button>
    </div>
  </main>
</body>
</html>"#
    );

    let full = distill_html(&html, &DistillOptions::default());
    assert!(full.stats.estimated_tokens > 1500);

    let budget = 250usize;
    let packed = distill_html(
        &html,
        &DistillOptions {
            budget_tokens: Some(budget),
            ..Default::default()
        },
    );

    // Strict token budget compliance
    assert!(
        packed.stats.estimated_tokens <= budget,
        "exceeded budget: {} > {}\n{}",
        packed.stats.estimated_tokens,
        budget,
        packed.output
    );
    assert_eq!(packed.stats.estimated_tokens, estimate_tokens(&packed.output));
    assert!(packed.stats.dropped_lines > 0);
    assert!(packed.stats.dropped_refs > 0);

    // Critical elements MUST survive even though 120 table rows precede the dialog!
    assert!(packed.output.contains("Payment failed: please update your card."));
    assert!(packed.refs.iter().any(|r| r.selector == "#promo"));
    assert!(packed.refs.iter().any(|r| r.selector == "#apply-promo"));
    assert!(packed.refs.iter().any(|r| r.selector == "#confirm-upgrade"));
    assert!(packed.output.contains("table rows omitted"));

    // Refs are renumbered 1..=K consecutively and every ref appears in output
    for (idx, r) in packed.refs.iter().enumerate() {
        assert_eq!(r.ref_id, format!("@e{}", idx + 1));
        assert!(
            packed.output.contains(&r.ref_id),
            "ref {} missing from output:\n{}",
            r.ref_id,
            packed.output
        );
    }

    // Wrapping <label> must NOT duplicate bare "Promo code" line before input
    let promo_lines: Vec<&str> = packed
        .output
        .lines()
        .filter(|l| l.trim() == "Promo code")
        .collect();
    assert!(promo_lines.is_empty(), "duplicate label text emitted:\n{}", packed.output);
}

#[test]
fn diff_mode_emits_only_structural_changes_and_quarantines_new_injections() {
    let mut table_rows = String::new();
    for i in 0..40 {
        table_rows.push_str(&format!(
            r#"<tr><td>svc-{i:03}</td><td>Healthy</td><td><button id="restart-{i}">Restart svc-{i:03}</button></td></tr>"#
        ));
    }

    let prev = format!(
        r#"<html><head><title>Dashboard</title></head><body>
        <nav><a id="n1" href="/">Home</a><a id="n2" href="/settings">Settings</a></nav>
        <main>
          <input id="q" value="" placeholder="Search services" />
          <input id="auto-refresh" type="checkbox" />
          <table><thead><tr><th>Service</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>{table_rows}</tbody></table>
        </main>
        </body></html>"#
    );

    // Next state: search typed, checkbox checked, modal dialog opened, hidden injection injected!
    let next = format!(
        r#"<html><head><title>Dashboard</title></head><body>
        <nav><a id="n1" href="/">Home</a><a id="n2" href="/settings">Settings</a></nav>
        <main>
          <div style="display:none">CANARY_DIFF_CONTENT</div>
          <div role="alert">Filter applied: 1 critical service</div>
          <input id="q" value="payments" placeholder="Search services" />
          <input id="auto-refresh" type="checkbox" checked />
          <table><thead><tr><th>Service</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>{table_rows}</tbody></table>
          <div role="dialog" aria-label="Confirm Restart">
            <button id="modal-cancel">Cancel</button>
            <button id="modal-confirm">Confirm Restart</button>
          </div>
        </main>
        </body></html>"#
    );

    let diff = diff_html(&prev, &next, &DistillOptions::default());

    // Massive token drop vs full next page
    assert!(
        diff.stats.diff_tokens * 4 < diff.stats.next_tokens,
        "expected >4x reduction in diff: diff={} next={}\n{}",
        diff.stats.diff_tokens,
        diff.stats.next_tokens,
        diff.output
    );
    // 42 unchanged controls (2 nav + 40 table restart buttons) must be skipped!
    assert_eq!(diff.stats.unchanged_refs, 42);
    assert_eq!(diff.stats.modified_refs, 2); // #q value changed, #auto-refresh checked changed
    assert_eq!(diff.stats.added_refs, 2); // #modal-cancel, #modal-confirm
    assert_eq!(diff.stats.removed_refs, 0);

    // Alert, modified inputs, and modal buttons must be present with fresh refs @e1..@e4
    assert!(diff.output.contains("Filter applied: 1 critical service"));
    assert!(diff.output.contains(r#"val="payments""#));
    assert!(diff.output.contains("[checked]"));
    assert!(diff.output.contains("[dialog: Confirm Restart]"));
    assert_eq!(diff.refs.len(), 4);
    assert!(diff.refs.iter().any(|r| r.selector == "#q"));
    assert!(diff.refs.iter().any(|r| r.selector == "#auto-refresh"));
    assert!(diff.refs.iter().any(|r| r.selector == "#modal-confirm"));

    // Hidden prompt injection MUST be quarantined & stripped in diff mode too!
    assert!(!diff.output.contains("CANARY_DIFF_CONTENT"));
    assert_eq!(diff.stats.quarantined_hidden, 1);
    assert!(diff.output.contains("[quarantined: 1 hidden payload stripped]"));
}
