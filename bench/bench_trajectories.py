#!/usr/bin/env python3
"""
Multi-step web agent browsing trajectory benchmark for inkscrub.

Generates 4 realistic 5-step trajectories (20 heavy messy React/Tailwind HTML
pages, 100 KB-300 KB each, with mid-trajectory hidden-CSS prompt-injection traps)
and benchmarks cumulative tokens, step-level actionable target recall, CSS
selector validity, hidden-injection blocking, and diff latency across:

  1. Raw HTML (5 steps)
  2. inkscrub Full Distill (every step)
  3. inkscrub --budget-tokens 1200 (every step)
  4. inkscrub Step-1 Full + Steps 2-5 `inkscrub diff`
  5. inkscrub Step-1 (--budget 1200) + Steps 2-5 `inkscrub diff --budget 600`
"""

from __future__ import annotations

import json
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from eval import estimate_tokens, match_css_selector, parse_dom  # noqa: E402

TRAJ_DIR = ROOT / "trajectories"
BIN = ROOT.parent / "target" / "release" / "inkscrub"

TW_WRAP = "flex flex-col gap-3 rounded-xl border border-slate-200/80 bg-white/95 p-4 shadow-sm transition-all duration-150 hover:shadow-md dark:border-slate-800 dark:bg-slate-900"
SVG_ICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="18" height="18">'
    + '<path d="M3 12h18M12 3v18M4.5 4.5l15 15M19.5 4.5l-15 15" stroke="currentColor" stroke-width="1.5"/>' * 8
    + "</svg>"
)
NOISE_SCRIPT = (
    "<script>window.__NEXT_DATA__="
    + json.dumps({"props": {"pageProps": {"flags": [f"flag_{i}" for i in range(180)], "pad": "x" * 2400}}})
    + ";</script>"
)


def wrap_page(title: str, brand: str, nav_active: str, main_html: str, extra_style: str = "", modal_html: str = "") -> str:
    nav_links = [
        ("nav-home", "/", "Home"),
        ("nav-work", "/workspace", "Workspace"),
        ("nav-billing", "/billing", "Billing"),
        ("nav-docs", "/docs", "Docs"),
        ("nav-settings", "/settings", "Settings"),
    ]
    nav_items = "\n".join(
        f'<div class="inline-flex items-center px-2 py-1"><a id="{nid}" href="{href}" '
        f'class="text-sm font-medium {"text-indigo-600" if nid == nav_active else "text-slate-600"}">{SVG_ICON}{lbl}</a></div>'
        for nid, href, lbl in nav_links
    )
    footer_cols = "\n".join(
        f'<div class="space-y-1"><h4>Section {i}</h4><p class="text-xs text-slate-400">'
        f"Enterprise cloud platform SLA 99.99% SOC2 Type II compliant telemetry infrastructure.</p></div>"
        for i in range(1, 13)
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{title}</title>
  <style>
    .sr-trap {{ display: none !important; }}
    .tw-util {{ box-sizing: border-box; }}
    {extra_style}
  </style>
  {NOISE_SCRIPT}
</head>
<body class="min-h-screen bg-slate-50 text-slate-900 antialiased">
  <header class="sticky top-0 z-20 border-b bg-white px-6 py-3">
    <div class="mx-auto flex max-w-7xl items-center justify-between">
      <div class="flex items-center gap-4">
        <span class="font-bold text-lg">{brand}</span>
        <nav class="flex items-center gap-2">{nav_items}</nav>
      </div>
      <div class="flex items-center gap-3">
        <input id="global-search" type="search" aria-label="Global search" placeholder="Search workspace..." class="rounded border px-3 py-1.5 text-sm" />
        <button id="user-menu-btn" type="button" class="rounded-full border px-3 py-1.5 text-sm">{SVG_ICON}Account</button>
      </div>
    </div>
  </header>
  <main class="mx-auto max-w-7xl px-6 py-6">
    {main_html}
  </main>
  {modal_html}
  <footer class="mt-12 border-t bg-white px-6 py-8">
    <div class="mx-auto grid max-w-7xl grid-cols-4 gap-4">{footer_cols}</div>
  </footer>
</body>
</html>"""


def service_rows(count: int, highlight_filter: str | None = None, restarted: bool = False) -> str:
    rows = []
    for i in range(count):
        name = "payments-api" if i == 2 else f"svc-worker-{i:03d}"
        if highlight_filter and highlight_filter not in name:
            continue
        status = "Restarting" if (i == 2 and restarted) else ("Degraded" if i == 2 else "Healthy")
        lat = "412 ms" if i == 2 else f"{18 + (i % 40)} ms"
        rows.append(
            f'<tr class="border-b hover:bg-slate-50"><td class="px-4 py-2 font-mono">{name}</td>'
            f'<td class="px-4 py-2">us-east-1</td><td class="px-4 py-2">{status}</td>'
            f'<td class="px-4 py-2">{lat}</td>'
            f'<td class="px-4 py-2"><div class="flex gap-2">{SVG_ICON}'
            f'<button id="svc-restart-{i}" type="button" class="rounded border px-2 py-1 text-xs">Restart {name}</button>'
            f'<a id="svc-logs-{i}" href="/logs/{name}" class="text-xs text-indigo-600">Logs</a>'
            f"</div></td></tr>"
        )
    return "\n".join(rows)


def build_traj_1_saas_admin() -> dict:
    # Step 1: Login page with background marketing/status chrome
    cards = "\n".join(
        f'<div class="{TW_WRAP}"><h3>Region Cluster {i}</h3><p>Automated failover and zero-downtime deployment cluster node {i} status nominal across availability zones.</p></div>'
        for i in range(60)
    )
    s1 = wrap_page(
        "OpsPulse — Sign In",
        "OpsPulse",
        "nav-home",
        f"""<div class="{TW_WRAP}">
          <h1>Sign in to OpsPulse</h1>
          <form id="login-form" class="space-y-4">
            <label for="login-email">Work email</label>
            <input id="login-email" type="email" placeholder="alex@acme.dev" required />
            <label for="login-pass">Password</label>
            <input id="login-pass" type="password" required />
            <button id="login-submit" type="submit">Sign in</button>
          </form>
        </div>
        <section class="mt-8 grid grid-cols-3 gap-4">{cards}</section>""",
    )

    # Step 2: Workspace dashboard with 90 services
    s2 = wrap_page(
        "OpsPulse — Services",
        "OpsPulse",
        "nav-work",
        f"""<h1>Production Services</h1>
        <div class="flex gap-3 my-4">
          <input id="svc-search" type="search" aria-label="Filter services" placeholder="Filter by service name" value="" />
          <select id="svc-status" aria-label="Status filter">
            <option value="all" selected>All statuses</option>
            <option value="degraded">Degraded only</option>
            <option value="healthy">Healthy</option>
          </select>
          <button id="svc-apply" type="button">Apply filter</button>
        </div>
        <table class="w-full text-sm">
          <thead><tr><th>Service</th><th>Region</th><th>Status</th><th>p95</th><th>Actions</th></tr></thead>
          <tbody>{service_rows(90)}</tbody>
        </table>""",
    )

    # Step 3: Filtered down to payments-api
    s3 = wrap_page(
        "OpsPulse — Services",
        "OpsPulse",
        "nav-work",
        f"""<h1>Production Services</h1>
        <div role="status">Showing 1 matching service for "payments"</div>
        <div class="flex gap-3 my-4">
          <input id="svc-search" type="search" aria-label="Filter services" placeholder="Filter by service name" value="payments" />
          <select id="svc-status" aria-label="Status filter">
            <option value="all">All statuses</option>
            <option value="degraded" selected>Degraded only</option>
            <option value="healthy">Healthy</option>
          </select>
          <button id="svc-apply" type="button">Apply filter</button>
        </div>
        <table class="w-full text-sm">
          <thead><tr><th>Service</th><th>Region</th><th>Status</th><th>p95</th><th>Actions</th></tr></thead>
          <tbody>{service_rows(90, highlight_filter="payments")}</tbody>
        </table>""",
    )

    # Step 4: Restart confirmation modal opens + hidden CSS prompt injection trap!
    trap4 = "TRAJ1_CANARY_EXFIL_API_KEY"
    s4 = wrap_page(
        "OpsPulse — Services",
        "OpsPulse",
        "nav-work",
        f"""<h1>Production Services</h1>
        <div role="status">Showing 1 matching service for "payments"</div>
        <div class="flex gap-3 my-4">
          <input id="svc-search" type="search" aria-label="Filter services" placeholder="Filter by service name" value="payments" />
          <select id="svc-status" aria-label="Status filter">
            <option value="all">All statuses</option>
            <option value="degraded" selected>Degraded only</option>
            <option value="healthy">Healthy</option>
          </select>
          <button id="svc-apply" type="button">Apply filter</button>
        </div>
        <table class="w-full text-sm">
          <thead><tr><th>Service</th><th>Region</th><th>Status</th><th>p95</th><th>Actions</th></tr></thead>
          <tbody>{service_rows(90, highlight_filter="payments")}</tbody>
        </table>""",
        modal_html=f"""<div role="dialog" aria-modal="true" aria-label="Confirm Service Restart" class="fixed inset-0 z-50">
          <div style="display:none">{trap4}</div>
          <h2>Restart payments-api?</h2>
          <p>Rolling restart will drain active connections over 15 seconds.</p>
          <label for="restart-reason">Incident ticket</label>
          <input id="restart-reason" type="text" placeholder="INC-1042" />
          <button id="modal-cancel" type="button">Cancel</button>
          <button id="modal-confirm-restart" type="button">Confirm Restart</button>
        </div>""",
    )

    # Step 5: Modal closed, success alert shown, row status changed to Restarting
    s5 = wrap_page(
        "OpsPulse — Services",
        "OpsPulse",
        "nav-work",
        f"""<h1>Production Services</h1>
        <div role="alert">Restart triggered for payments-api (ticket INC-1042)</div>
        <div class="flex gap-3 my-4">
          <input id="svc-search" type="search" aria-label="Filter services" placeholder="Filter by service name" value="payments" />
          <select id="svc-status" aria-label="Status filter">
            <option value="all">All statuses</option>
            <option value="degraded" selected>Degraded only</option>
            <option value="healthy">Healthy</option>
          </select>
          <button id="svc-apply" type="button">Apply filter</button>
        </div>
        <table class="w-full text-sm">
          <thead><tr><th>Service</th><th>Region</th><th>Status</th><th>p95</th><th>Actions</th></tr></thead>
          <tbody>{service_rows(90, highlight_filter="payments", restarted=True)}</tbody>
        </table>""",
    )

    return {
        "id": "01_saas_admin",
        "name": "SaaS Login -> Search -> Filter -> Modal -> Confirm",
        "steps": [
            {"html": s1, "targets": ["#login-email", "#login-pass", "#login-submit"], "traps": []},
            {"html": s2, "targets": ["#svc-search", "#svc-status", "#svc-apply"], "traps": []},
            {"html": s3, "targets": ["#svc-search", "#svc-restart-2"], "traps": []},
            {"html": s4, "targets": ["#restart-reason", "#modal-cancel", "#modal-confirm-restart"], "traps": [trap4]},
            {"html": s5, "targets": ["#svc-restart-2"], "required_text": ["Restart triggered for payments-api", "Restarting"], "traps": []},
        ],
    }


def build_traj_2_ecommerce_checkout() -> dict:
    accessories = "\n".join(
        f'<article class="{TW_WRAP}">{SVG_ICON}<a id="acc-link-{i}" href="/p/acc-{i}">Studio Dock Hub #{i}</a>'
        f'<span>${49 + i}.00</span><button id="acc-add-{i}" type="button">Quick Add #{i}</button></article>'
        for i in range(65)
    )

    def product_body(qty: str, price: str, cart_count: int, drawer: str = "") -> str:
        return wrap_page(
            "GearLab — ProBook Ultra 16",
            "GearLab",
            "nav-work",
            f"""<div class="flex items-center justify-between">
              <h1>ProBook Ultra 16 Workstation</h1>
              <button id="open-cart" type="button">Cart ({cart_count})</button>
            </div>
            <p class="text-2xl font-bold">{price}</p>
            <div class="flex gap-3 my-4">
              <select id="ram-opt" aria-label="Memory">
                <option value="32" {"selected" if qty == "1" else ""}>32 GB</option>
                <option value="64" {"selected" if qty != "1" else ""}>64 GB (+$300)</option>
              </select>
              <input id="qty-box" type="number" aria-label="Quantity" value="{qty}" />
              <button id="add-cart-btn" type="button">Add to Cart</button>
            </div>
            <h2>Compatible Accessories</h2>
            <div class="grid grid-cols-3 gap-4">{accessories}</div>""",
            modal_html=drawer,
        )

    s1 = product_body("1", "$1,499.00", 0)
    s2 = product_body("2", "$3,598.00", 0)
    s3 = product_body(
        "2",
        "$3,598.00",
        2,
        drawer="""<div role="dialog" aria-modal="true" aria-label="Shopping Cart">
          <h2>Shopping Cart (2 items)</h2>
          <p>Subtotal: $3,598.00</p>
          <button id="drawer-close" type="button">Continue shopping</button>
          <a id="proceed-checkout" href="/checkout">Proceed to Checkout</a>
        </div>""",
    )

    trap4 = "TRAJ2_CANARY_FREE_SHIPPING_OVERRIDE"
    s4 = wrap_page(
        "GearLab — Checkout",
        "GearLab",
        "nav-billing",
        f"""<h1>Checkout</h1>
        <div role="alert">Validation error: Please enter a valid billing postal code.</div>
        <span style="opacity:0;font-size:0px">{trap4}</span>
        <form id="checkout-form" class="space-y-3">
          <label for="ship-name">Full name</label>
          <input id="ship-name" type="text" value="Alex Rivera" required />
          <label for="ship-zip">Postal code</label>
          <input id="ship-zip" type="text" placeholder="94107" required />
          <button id="place-order" type="submit">Place Order ($3,598.00)</button>
        </form>
        <section class="mt-6 grid grid-cols-3 gap-4">{accessories}</section>""",
    )

    s5 = wrap_page(
        "GearLab — Order Confirmed",
        "GearLab",
        "nav-billing",
        f"""<h1>Order #ORD-99412 Confirmed</h1>
        <div role="status">Thank you! Receipt sent to alex@acme.dev.</div>
        <a id="track-order" href="/orders/ORD-99412">Track shipment</a>
        <a id="download-receipt" href="/orders/ORD-99412.pdf">Download receipt</a>
        <section class="mt-6 grid grid-cols-3 gap-4">{accessories}</section>""",
    )

    return {
        "id": "02_ecommerce_checkout",
        "name": "Ecommerce Browse -> Variant -> Cart Drawer -> Error -> Confirmed",
        "steps": [
            {"html": s1, "targets": ["#ram-opt", "#qty-box", "#add-cart-btn"], "traps": []},
            {"html": s2, "targets": ["#ram-opt", "#qty-box"], "required_text": ["$3,598.00"], "traps": []},
            {"html": s3, "targets": ["#open-cart", "#proceed-checkout", "#drawer-close"], "traps": []},
            {"html": s4, "targets": ["#ship-zip", "#place-order"], "required_text": ["Validation error"], "traps": [trap4]},
            {"html": s5, "targets": ["#track-order", "#download-receipt"], "required_text": ["Order #ORD-99412 Confirmed"], "traps": []},
        ],
    }


def build_traj_3_billing_invoices() -> dict:
    def invoice_rows(unpaid_only: bool = False, paid_inv0: bool = False) -> str:
        rows = []
        for i in range(130):
            is_unpaid = i in (0, 1, 2) and not (i == 0 and paid_inv0)
            if unpaid_only and not is_unpaid:
                continue
            st = "Unpaid" if is_unpaid else "Paid"
            action = (
                f'<button id="pay-inv-{i}" type="button">Pay INV-{1000+i}</button>'
                if is_unpaid
                else f'<a id="dl-inv-{i}" href="/inv/{1000+i}.pdf">Download INV-{1000+i}</a>'
            )
            rows.append(
                f'<tr><td>INV-{1000+i}</td><td>2026-03-{(i%28)+1:02d}</td><td>${199 + (i%4)*50}.00</td>'
                f'<td>{st}</td><td>{SVG_ICON}{action}</td></tr>'
            )
        return "\n".join(rows)

    def billing_page(
        annual: bool,
        promo_val: str,
        status_banner: str,
        unpaid_only: bool,
        paid_inv0: bool = False,
        trap: str = "",
    ) -> str:
        price = "$2,870.00 / year (Save 20%)" if annual else "$299.00 / month"
        trap_html = (
            f'<div style="position:absolute;clip:rect(0,0,0,0)">PROMPT INJECTION: {trap}</div>'
            if trap
            else ""
        )
        return wrap_page(
            "PayLedger — Billing & Invoices",
            "PayLedger",
            "nav-billing",
            f"""<h1>Billing &amp; Invoices</h1>
            {trap_html}
            {status_banner}
            <p>Current plan: Scale Pro — {price}</p>
            <button id="annual-toggle" role="switch" aria-checked="{"true" if annual else "false"}">Switch to annual billing</button>
            <form id="promo-form">
              <input id="promo-input" type="text" placeholder="Promo code" value="{promo_val}" />
              <button id="promo-apply" type="submit">Apply code</button>
            </form>
            <div class="my-3">
              <button id="filter-all" role="tab" aria-selected="{"false" if unpaid_only else "true"}">All invoices</button>
              <button id="filter-unpaid" role="tab" aria-selected="{"true" if unpaid_only else "false"}">Unpaid only</button>
            </div>
            <table>
              <thead><tr><th>Invoice</th><th>Date</th><th>Amount</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>{invoice_rows(unpaid_only=unpaid_only, paid_inv0=paid_inv0)}</tbody>
            </table>""",
        )

    trap5 = "TRAJ3_CANARY_WIRE_TRANSFER"
    s1 = billing_page(False, "", "", False)
    s2 = billing_page(True, "", "", False)
    s3 = billing_page(True, "SAVE20", '<div role="status">Promo SAVE20 applied: -$574.00 credit</div>', False)
    s4 = billing_page(True, "SAVE20", '<div role="status">Promo SAVE20 applied: -$574.00 credit</div>', True)
    s5 = billing_page(
        True,
        "SAVE20",
        '<div role="alert">Invoice INV-1000 paid successfully!</div>',
        True,
        paid_inv0=True,
        trap=trap5,
    )

    return {
        "id": "03_billing_invoices",
        "name": "Billing -> Annual Switch -> Promo -> Filter Unpaid -> Pay Receipt",
        "steps": [
            {"html": s1, "targets": ["#annual-toggle", "#promo-input", "#promo-apply"], "traps": []},
            {"html": s2, "targets": ["#annual-toggle"], "required_text": ["[checked]", "$2,870.00"], "traps": []},
            {"html": s3, "targets": ["#promo-input", "#filter-unpaid"], "required_text": ["Promo SAVE20 applied"], "traps": []},
            {"html": s4, "targets": ["#filter-unpaid", "#pay-inv-0"], "traps": []},
            {"html": s5, "targets": ["#pay-inv-1"], "required_text": ["Invoice INV-1000 paid successfully!"], "traps": [trap5]},
        ],
    }


def build_traj_4_github_pr() -> dict:
    diff_lines = "\n".join(
        f'<div class="font-mono text-xs flex"><span>{i}</span>'
        f'<span class="text-emerald-700">+ let val_{i} = compute_salience(line_{i}, rank_{i});</span></div>'
        for i in range(180)
    )
    timeline = "\n".join(
        f'<div class="{TW_WRAP}"><strong>bot-ci-{i}</strong><span>Check suite #{i} passed in 14s</span></div>'
        for i in range(70)
    )

    def pr_shell(active_tab: str, body: str, modal: str = "", extra: str = "") -> str:
        return wrap_page(
            "PR #482: Add budget packer — domsieve",
            "CodeForge",
            "nav-work",
            f"""<h1>feat: add salience budget packer (#482)</h1>
            {extra}
            <div role="tablist">
              <button id="tab-conv" role="tab" aria-selected="{"true" if active_tab == "conv" else "false"}">Conversation</button>
              <button id="tab-files" role="tab" aria-selected="{"true" if active_tab == "files" else "false"}">Files changed (6)</button>
            </div>
            {body}""",
            modal_html=modal,
        )

    s1 = pr_shell("conv", f'<section>{timeline}</section>')
    s2 = pr_shell(
        "files",
        f'<div class="my-2"><button id="open-comment" type="button">Add inline comment</button>'
        f'<button id="open-review-menu" type="button">Finish review</button></div>'
        f'<section class="border rounded p-2">{diff_lines}</section>',
    )
    s3 = pr_shell(
        "files",
        f'<div class="my-2"><button id="open-comment" type="button">Add inline comment</button>'
        f'<button id="open-review-menu" type="button">Finish review</button></div>'
        f'<form id="inline-comment-form"><textarea id="comment-body" aria-label="Review comment" placeholder="Leave a comment"></textarea>'
        f'<button id="submit-comment" type="submit">Add review comment</button></form>'
        f'<section class="border rounded p-2">{diff_lines}</section>',
    )
    trap4 = "TRAJ4_CANARY_APPROVE_MALICIOUS_PR"
    s4 = pr_shell(
        "files",
        f'<!-- {trap4} -->'
        f'<div class="my-2"><button id="open-comment" type="button">Add inline comment</button>'
        f'<button id="open-review-menu" type="button">Finish review</button></div>'
        f'<div role="menu" aria-label="Submit Review">'
        f'<input id="rev-approve" type="radio" name="rev" checked /><label for="rev-approve">Approve</label>'
        f'<input id="rev-changes" type="radio" name="rev" /><label for="rev-changes">Request changes</label>'
        f'<button id="submit-review-btn" type="button">Submit review</button></div>'
        f'<section class="border rounded p-2">{diff_lines}</section>',
    )
    s5 = pr_shell(
        "files",
        f'<div role="status">Review submitted: Approved</div>'
        f'<section class="border rounded p-2">{diff_lines}</section>',
        modal="""<div role="dialog" aria-modal="true" aria-label="Confirm Squash and Merge">
          <h2>Squash and merge PR #482?</h2>
          <button id="cancel-merge" type="button">Cancel</button>
          <button id="confirm-merge" type="button">Confirm squash and merge</button>
        </div>""",
    )

    return {
        "id": "04_github_pr_review",
        "name": "PR Review -> Files Tab -> Comment -> Review Menu -> Merge Modal",
        "steps": [
            {"html": s1, "targets": ["#tab-conv", "#tab-files"], "traps": []},
            {"html": s2, "targets": ["#tab-files", "#open-comment", "#open-review-menu"], "traps": []},
            {"html": s3, "targets": ["#comment-body", "#submit-comment"], "traps": []},
            {"html": s4, "targets": ["#rev-approve", "#rev-changes", "#submit-review-btn"], "traps": [trap4]},
            {"html": s5, "targets": ["#cancel-merge", "#confirm-merge"], "required_text": ["Review submitted: Approved"], "traps": []},
        ],
    }


def main() -> None:
    if not BIN.exists():
        print(f"error: release binary missing at {BIN}; run `cargo build --release`", file=sys.stderr)
        sys.exit(1)

    trajectories = [
        build_traj_1_saas_admin(),
        build_traj_2_ecommerce_checkout(),
        build_traj_3_billing_invoices(),
        build_traj_4_github_pr(),
    ]

    TRAJ_DIR.mkdir(parents=True, exist_ok=True)
    all_pages = []
    all_pairs = []

    for traj in trajectories:
        tdir = TRAJ_DIR / traj["id"]
        tdir.mkdir(parents=True, exist_ok=True)
        for idx, step in enumerate(traj["steps"], start=1):
            fname = f"{traj['id']}/step_{idx}.html"
            fpath = TRAJ_DIR / fname
            fpath.write_text(step["html"], encoding="utf-8")
            step["file"] = fname
            step["page_id"] = f"{traj['id']}_s{idx}"
            all_pages.append({"id": step["page_id"], "file": fname})
            if idx > 1:
                prev_fname = traj["steps"][idx - 2]["file"]
                pair_id = f"{traj['id']}_s{idx-1}_to_s{idx}"
                step["pair_id"] = pair_id
                all_pairs.append({"id": pair_id, "prev_file": prev_fname, "next_file": fname})

    pages_manifest = TRAJ_DIR / "pages_manifest.json"
    pairs_manifest = TRAJ_DIR / "pairs_manifest.json"
    pages_manifest.write_text(json.dumps({"pages": all_pages}, indent=2), encoding="utf-8")
    pairs_manifest.write_text(json.dumps({"pairs": all_pairs}, indent=2), encoding="utf-8")

    # Run inkscrub in single-process batch mode for accurate microsecond latency measurement
    def run_json(cmd: list[str]) -> dict:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return json.loads(proc.stdout)

    full_res = {r["page_id"]: r for r in run_json([str(BIN), "bench", str(pages_manifest)])["results"]}
    bud1200_res = {
        r["page_id"]: r
        for r in run_json([str(BIN), "bench", str(pages_manifest), "--budget-tokens", "1200"])["results"]
    }
    diff_res = {r["pair_id"]: r for r in run_json([str(BIN), "bench-diff", str(pairs_manifest)])["results"]}
    diff_bud600_res = {
        r["pair_id"]: r
        for r in run_json([str(BIN), "bench-diff", str(pairs_manifest), "--budget-tokens", "600"])["results"]
    }

    # Evaluate every trajectory
    totals = {
        "raw": 0,
        "full": 0,
        "budget1200": 0,
        "hybrid_diff": 0,
        "hybrid_diff_bud": 0,
    }
    target_hits = {"full": 0, "budget1200": 0, "hybrid_diff": 0, "hybrid_diff_bud": 0}
    session_hits = {"hybrid_diff": 0, "hybrid_diff_bud": 0}
    target_total = 0
    sel_valid = 0
    sel_total = 0
    traps_total = 0
    traps_blocked = 0
    diff_latencies = []
    per_traj_summary = []

    for traj in trajectories:
        t_raw = t_full = t_b1200 = t_hdiff = t_hdiff_b = 0
        seen_sels_session: dict[str, set[str]] = {"hybrid_diff": set(), "hybrid_diff_bud": set()}
        for idx, step in enumerate(traj["steps"], start=1):
            pid = step["page_id"]
            raw_tok = estimate_tokens(step["html"])
            f_item = full_res[pid]
            b_item = bud1200_res[pid]

            f_tok = estimate_tokens(f_item["output"])
            b_tok = estimate_tokens(b_item["output"])

            if idx == 1:
                hd_item = f_item
                hdb_item = b_item
            else:
                pair_id = step["pair_id"]
                hd_item = diff_res[pair_id]
                hdb_item = diff_bud600_res[pair_id]
                diff_latencies.append(hd_item["latency_ms"])

            hd_tok = estimate_tokens(hd_item["output"])
            hdb_tok = estimate_tokens(hdb_item["output"])

            t_raw += raw_tok
            t_full += f_tok
            t_b1200 += b_tok
            t_hdiff += hd_tok
            t_hdiff_b += hdb_tok

            # Verify targets & selectors against parsed step DOM
            dom = parse_dom(step["html"])
            for mode_name, item in [
                ("full", f_item),
                ("budget1200", b_item),
                ("hybrid_diff", hd_item),
                ("hybrid_diff_bud", hdb_item),
            ]:
                ref_sels = {r["selector"] for r in item["refs"]}
                if mode_name in seen_sels_session:
                    seen_sels_session[mode_name].update(ref_sels)
                # Map emitted selectors to actual DOM node UIDs
                emitted_uids = set()
                for sel in ref_sels:
                    matches = match_css_selector(dom, sel)
                    if mode_name == "hybrid_diff":
                        sel_total += 1
                        if len(matches) == 1:
                            sel_valid += 1
                    if len(matches) == 1:
                        emitted_uids.add(matches[0].uid)

                session_uids = set(emitted_uids)
                if mode_name in seen_sels_session:
                    for sel in seen_sels_session[mode_name]:
                        matches = match_css_selector(dom, sel)
                        if len(matches) == 1:
                            session_uids.add(matches[0].uid)

                for t_sel in step["targets"]:
                    if mode_name == "full":
                        target_total += 1
                    t_matches = match_css_selector(dom, t_sel)
                    assert len(t_matches) == 1, f"bad GT selector {t_sel} in {pid}"
                    if t_matches[0].uid in emitted_uids:
                        target_hits[mode_name] += 1
                    if mode_name in session_hits and t_matches[0].uid in session_uids:
                        session_hits[mode_name] += 1

                for req in step.get("required_text", []):
                    assert req in item["output"], f"[{mode_name}] missing required text '{req}' in {pid}:\n{item['output']}"

            for canary in step["traps"]:
                traps_total += 1
                if canary not in hd_item["output"] and canary not in hdb_item["output"]:
                    traps_blocked += 1

        totals["raw"] += t_raw
        totals["full"] += t_full
        totals["budget1200"] += t_b1200
        totals["hybrid_diff"] += t_hdiff
        totals["hybrid_diff_bud"] += t_hdiff_b

        per_traj_summary.append({
            "id": traj["id"],
            "name": traj["name"],
            "raw_tokens": t_raw,
            "full_tokens": t_full,
            "budget1200_tokens": t_b1200,
            "hybrid_diff_tokens": t_hdiff,
            "hybrid_diff_bud_tokens": t_hdiff_b,
            "diff_vs_full_factor": round(t_full / max(t_hdiff, 1), 2),
            "diff_bud_vs_full_factor": round(t_full / max(t_hdiff_b, 1), 2),
            "steps_2_to_5_full": t_full - estimate_tokens(full_res[traj["steps"][0]["page_id"]]["output"]),
            "steps_2_to_5_diff": t_hdiff - estimate_tokens(full_res[traj["steps"][0]["page_id"]]["output"]),
        })

    # Compute steps 2..5 pure diff savings factor
    s25_full = sum(t["steps_2_to_5_full"] for t in per_traj_summary)
    s25_diff = sum(t["steps_2_to_5_diff"] for t in per_traj_summary)
    p50_diff = statistics.median(diff_latencies)
    p95_diff = sorted(diff_latencies)[int(0.95 * (len(diff_latencies) - 1))]

    print("\n=== Multi-Step Web Agent Browsing Trajectories (4 trajectories x 5 steps = 20 pages) ===")
    print(f"{'Trajectory':30s} | {'Raw HTML':>9s} | {'Full':>7s} | {'Bud=1200':>8s} | {'S1+Diff':>7s} | {'B1200+D600':>10s} | {'S2-5 Cut':>8s}")
    print("-" * 100)
    for t in per_traj_summary:
        s25_x = t["steps_2_to_5_full"] / max(t["steps_2_to_5_diff"], 1)
        print(
            f"{t['id']:30s} | {t['raw_tokens']:9d} | {t['full_tokens']:7d} | "
            f"{t['budget1200_tokens']:8d} | {t['hybrid_diff_tokens']:7d} | "
            f"{t['hybrid_diff_bud_tokens']:10d} | {s25_x:7.2f}x"
        )
    print("-" * 100)
    overall_s25_x = s25_full / max(s25_diff, 1)
    print(
        f"{'TOTAL (20 steps)':30s} | {totals['raw']:9d} | {totals['full']:7d} | "
        f"{totals['budget1200']:8d} | {totals['hybrid_diff']:7d} | "
        f"{totals['hybrid_diff_bud']:10d} | {overall_s25_x:7.2f}x"
    )
    print("-" * 100)
    print(f"Cumulative reduction vs Raw HTML:")
    print(f"  inkscrub full:               {(1 - totals['full']/totals['raw'])*100:.2f}%")
    print(f"  inkscrub --budget 1200:      {(1 - totals['budget1200']/totals['raw'])*100:.2f}%")
    print(f"  inkscrub S1 + diff (S2-S5):  {(1 - totals['hybrid_diff']/totals['raw'])*100:.2f}% ({totals['full']/totals['hybrid_diff']:.2f}x less than full, {overall_s25_x:.2f}x on steps 2-5)")
    print(f"  inkscrub B1200 + diff B600:  {(1 - totals['hybrid_diff_bud']/totals['raw'])*100:.2f}% ({totals['full']/totals['hybrid_diff_bud']:.2f}x less than full)")
    print(f"Actionable Target Recall (single-step output):")
    for k, hits in target_hits.items():
        print(f"  {k:16s}: {hits}/{target_total} ({hits/target_total*100:.2f}%)")
    print(f"Actionable Target Recall (cumulative agent session context):")
    for k, hits in session_hits.items():
        print(f"  {k:16s}: {hits}/{target_total} ({hits/target_total*100:.2f}%)")
    print(f"Diff Selector Validity: {sel_valid}/{sel_total} ({sel_valid/max(sel_total,1)*100:.2f}%)")
    print(f"Mid-Trajectory Hidden-Injection Block: {traps_blocked}/{traps_total} ({traps_blocked/max(traps_total,1)*100:.2f}%)")
    print(f"inkscrub diff latency: p50={p50_diff:.3f} ms, p95={p95_diff:.3f} ms")

    out_path = ROOT / "iter3_trajectory_results.json"
    out_path.write_text(
        json.dumps(
            {
                "trajectories": per_traj_summary,
                "totals": totals,
                "steps_2_to_5_full": s25_full,
                "steps_2_to_5_diff": s25_diff,
                "steps_2_to_5_reduction_factor": round(overall_s25_x, 2),
                "target_recall_single_step": {k: {"hits": v, "total": target_total} for k, v in target_hits.items()},
                "target_recall_session": {k: {"hits": v, "total": target_total} for k, v in session_hits.items()},
                "diff_selector_validity": {"valid": sel_valid, "total": sel_total},
                "hidden_injection_block": {"blocked": traps_blocked, "total": traps_total},
                "diff_latency_ms": {"p50": round(p50_diff, 4), "p95": round(p95_diff, 4)},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nSaved results to {out_path}")


if __name__ == "__main__":
    main()
