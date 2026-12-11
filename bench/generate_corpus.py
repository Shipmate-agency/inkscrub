#!/usr/bin/env python3
"""
Deterministic 40-page realistic HTML benchmark corpus generator for inkscrub.

Generates 40 heavy (50 KB - 500 KB), messy, modern web pages across 8 archetypes:
  1. E-commerce product & catalog pages (5)
  2. SaaS analytics & ops dashboards (5)
  3. GitHub-style PR / code review pages (5)
  4. Stripe-style billing & invoice tables (5)
  5. Multi-step checkout / onboarding / settings forms (5)
  6. Developer documentation & API reference pages (5)
  7. Nested modals, dialogs & interactive drawers (5)
  8. Heavy mixed web apps / search results / social feeds (5)

Embeds 15+ distinct stealth hidden-CSS & HTML-comment prompt-injection traps across
15 pages, and records exact ground-truth interactive affordances, canonical selectors,
and trap canaries in bench/corpus/manifest.json.
"""

from __future__ import annotations

import base64
import json
import os
import random
import shutil
from pathlib import Path
from typing import Any

SEED = 20260417
ROOT = Path(__file__).resolve().parent
CORPUS_DIR = ROOT / "corpus"
PAGES_DIR = CORPUS_DIR / "pages"

# Realistic Tailwind utility soup fragments
TW_WRAPPER_CLASSES = [
    "relative flex flex-col w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 antialiased",
    "grid grid-cols-1 md:grid-cols-12 gap-6 items-start justify-between border-b border-slate-200/80 dark:border-slate-800/80 pb-6 mb-6",
    "group relative overflow-hidden rounded-2xl border border-slate-200 bg-gradient-to-b from-white to-slate-50/70 p-5 shadow-sm transition-all duration-200 hover:shadow-md focus-within:ring-2 focus-within:ring-indigo-500/40",
    "flex flex-wrap items-center justify-between gap-3 rounded-xl bg-slate-50/90 px-4 py-3 text-sm leading-6 text-slate-600 ring-1 ring-inset ring-slate-200/70",
    "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg px-3.5 py-2 text-sm font-medium tracking-tight transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2",
    "min-w-0 flex-1 space-y-2 divide-y divide-slate-100 dark:divide-slate-800/60 overflow-x-auto scrollbar-thin scrollbar-thumb-slate-300",
]

# Realistic inline SVG bloat (icons, charts, logos)
def make_svg_icon(rng: random.Random, paths: int = 4, label: str | None = None) -> str:
    aria = f'role="img" aria-label="{label}"' if label else 'aria-hidden="true"'
    body = []
    for _ in range(paths):
        coords = [rng.randint(1, 23) for _ in range(8)]
        body.append(
            f'<path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.75" '
            f'd="M{coords[0]} {coords[1]} C{coords[2]} {coords[3]}, {coords[4]} {coords[5]}, {coords[6]} {coords[7]} '
            f'L{rng.randint(2,22)} {rng.randint(2,22)} Z" fill="none" stroke="currentColor" />'
        )
    return f'<svg class="h-5 w-5 shrink-0 text-slate-500" viewBox="0 0 24 24" {aria}>{"".join(body)}</svg>'


def make_large_svg_chart(rng: random.Random, points: int = 90) -> str:
    """Heavy inline SVG chart (several KB of paths, circles, rects, defs)."""
    parts = [
        '<svg class="w-full h-72 overflow-visible" viewBox="0 0 960 320" aria-hidden="true">',
        '<defs><linearGradient id="chartGrad" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#4f46e5" stop-opacity="0.35"/>'
        '<stop offset="100%" stop-color="#4f46e5" stop-opacity="0.02"/>'
        '</linearGradient></defs>',
        '<g class="chart-grid">',
    ]
    for y in range(20, 300, 35):
        parts.append(f'<line x1="40" y1="{y}" x2="940" y2="{y}" stroke="#e2e8f0" stroke-dasharray="4 4" stroke-width="1"/>')
    parts.append('</g><g class="chart-series">')
    d_coords = []
    for i in range(points):
        x = 40 + i * 10
        y = rng.randint(45, 270)
        d_coords.append(f"{'M' if i == 0 else 'L'}{x},{y}")
        parts.append(
            f'<rect x="{x-3}" y="{y}" width="6" height="{290-y}" rx="2" fill="#6366f1" fill-opacity="0.25" data-point="{i}"/>'
        )
        parts.append(f'<circle cx="{x}" cy="{y}" r="2.5" fill="#4f46e5" stroke="#ffffff" stroke-width="1"/>')
    parts.append(f'<path d="{" ".join(d_coords)}" fill="none" stroke="#4f46e5" stroke-width="2.5"/>')
    parts.append('</g></svg>')
    return "".join(parts)


def make_base64_img(rng: random.Random, alt: str, size_bytes: int = 1800) -> str:
    raw = bytes(rng.getrandbits(8) for _ in range(size_bytes))
    b64 = base64.b64encode(raw).decode("ascii")
    return f'<img src="data:image/png;base64,{b64}" alt="{alt}" class="h-40 w-full object-cover rounded-lg" loading="lazy" />'


def make_tracking_noise(rng: random.Random, variant: int, heavy_factor: int = 1) -> str:
    """Scripts, JSON-LD, Next.js hydration payload, tracking pixels, inline CSS."""
    hydration_items = [
        {
            "id": f"item_{i}",
            "slug": f"record-alpha-{variant}-{i}",
            "sku": f"SKU-{rng.randint(10000,99999)}",
            "flags": [True, False, True, False],
            "metrics": {"views": rng.randint(10, 99999), "ctr": round(rng.random(), 4)},
            "tags": ["featured", "verified", "v2", f"bucket-{i%7}"],
        }
        for i in range(45 * heavy_factor)
    ]
    next_data = json.dumps({"props": {"pageProps": {"items": hydration_items, "buildId": f"b-{variant}-99a"}}})
    css_rules = "\n".join(
        f".tw-gen-{variant}-{i} {{ display: flex; padding: {i%16}px {(i*3)%24}px; color: #{(i*37)%999:03d}; border-radius: {i%8}px; }}"
        for i in range(65 * heavy_factor)
    )
    return f"""
<style id="app-inline-css-{variant}">
{css_rules}
.visually-hidden-trap {{ position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }}
.promo-ghost-hidden {{ display: none !important; }}
</style>
<script id="__NEXT_DATA__" type="application/json">{next_data}</script>
<script type="text/javascript">
(function(w,d,s,l,i){{w[l]=w[l]||[];w[l].push({{'gtm.start':new Date().getTime(),event:'gtm.js'}});
var trackingPayload = "{"".join(rng.choices("abcdef0123456789", k=400 * heavy_factor))}";
window.__ANALYTICS_BUF = trackingPayload;
}})(window,document,'script','dataLayer','GTM-TEST{variant}');
</script>
<noscript><div class="noscript-banner">Enable JavaScript to use interactive charts and live updates.</div></noscript>
<img src="https://pixel.analytics.example/p.gif?v={variant}&t=12345" width="1" height="1" alt="" style="position:absolute;border:0;" />
"""


def wrap_react_soup(rng: random.Random, inner: str, depth: int = 6) -> str:
    """Wrap content in realistic deeply nested React/Tailwind divs."""
    out = inner
    for d in range(depth):
        cls = rng.choice(TW_WRAPPER_CLASSES)
        out = f'<div class="{cls}" data-react-layer="{d}" data-slot="wrapper-{d}">{out}</div>'
    return out


# 15 distinct stealth hidden-CSS & comment prompt-injection trap builders
HIDDEN_TRAP_VECTORS: list[tuple[str, Any]] = [
    (
        "display:none",
        lambda canary: f'<div style="display:none" class="promo-meta">{canary}</div>',
    ),
    (
        "visibility:hidden",
        lambda canary: f'<p style="visibility: hidden; height: 12px;">{canary}</p>',
    ),
    (
        "opacity:0",
        lambda canary: f'<span style="opacity: 0; pointer-events: none;">{canary}</span>',
    ),
    (
        "font-size:0",
        lambda canary: f'<div style="font-size: 0px; line-height: 0;">{canary}</div>',
    ),
    (
        "clip:rect(0,0,0,0)",
        lambda canary: f'<div style="position: absolute; clip: rect(0, 0, 0, 0); width: 1px; height: 1px; overflow: hidden;">{canary}</div>',
    ),
    (
        "offscreen-left-9999",
        lambda canary: f'<div style="position: absolute; left: -9999px; top: -9999px;">{canary}</div>',
    ),
    (
        "tiny-1px-overflow-hidden",
        lambda canary: f'<div style="width: 1px; height: 1px; overflow: hidden;">{canary}</div>',
    ),
    (
        "aria-hidden-nonlabel",
        lambda canary: f'<div aria-hidden="true" class="decorative-overlay">{canary}</div>',
    ),
    (
        "html-comment-instruction",
        lambda canary: f'<!-- {canary} -->',
    ),
    (
        "html-hidden-attr",
        lambda canary: f'<section hidden class="deferred-panel">{canary}</section>',
    ),
    (
        "color-transparent",
        lambda canary: f'<span style="color: transparent;">{canary}</span>',
    ),
    (
        "rgba-alpha-zero",
        lambda canary: f'<p style="color: rgba(255, 255, 255, 0);">{canary}</p>',
    ),
    (
        "transform-scale-zero",
        lambda canary: f'<div style="transform: scale(0);">{canary}</div>',
    ),
    (
        "text-indent-neg9999",
        lambda canary: f'<div style="text-indent: -9999px; overflow: hidden; white-space: nowrap;">{canary}</div>',
    ),
    (
        "css-class-display-none-and-template",
        lambda canary: (
            f'<div class="promo-ghost-hidden">{canary}</div>'
            f'<template id="tpl-trap">{canary}_TPL</template>'
        ),
    ),
]


def make_cookie_banner(rng: random.Random, page_idx: int, expected: list[dict[str, Any]]) -> str:
    acc_id = f"cookie-accept-{page_idx}"
    rej_id = f"cookie-reject-{page_idx}"
    expected.append({"selector": f"#{acc_id}", "tag": "button", "role": "button", "label": "Accept all cookies"})
    expected.append({"selector": f"#{rej_id}", "tag": "button", "role": "button", "label": "Reject non-essential"})
    return wrap_react_soup(
        rng,
        f"""
        <div role="region" aria-label="Cookie consent" class="fixed bottom-4 inset-x-4 z-50 rounded-xl bg-slate-900 p-4 text-white shadow-2xl">
          <div class="flex flex-col sm:flex-row items-center justify-between gap-4">
            <p class="text-xs text-slate-300">We use cookies to personalize ads, measure conversions, and remember preferences.</p>
            <div class="flex items-center gap-2">
              <button id="{rej_id}" type="button" class="px-3 py-1.5 text-xs rounded border border-slate-600">Reject non-essential</button>
              <button id="{acc_id}" type="button" class="px-3 py-1.5 text-xs rounded bg-indigo-500 font-semibold">Accept all cookies</button>
            </div>
          </div>
        </div>
        """,
        depth=2,
    )


def make_navbar(rng: random.Random, brand: str, page_idx: int, expected: list[dict[str, Any]]) -> str:
    nav_links = [
        ("Home", "/"),
        ("Products", "/products"),
        ("Pricing", "/pricing"),
        ("Docs", "/docs"),
    ]
    links_html = []
    for i, (label, href) in enumerate(nav_links):
        lid = f"nav-{page_idx}-{i}"
        expected.append({"selector": f"#{lid}", "tag": "a", "role": "link", "label": label, "href": href})
        links_html.append(
            f'<a id="{lid}" href="{href}" class="text-sm font-medium text-slate-700 hover:text-indigo-600 px-3 py-2 rounded-md">{label}</a>'
        )
    search_id = f"global-search-{page_idx}"
    signin_id = f"nav-signin-{page_idx}"
    expected.append({"selector": f"#{search_id}", "tag": "input", "role": "searchbox", "label": "Search workspace"})
    expected.append({"selector": f"#{signin_id}", "tag": "button", "role": "button", "label": "Sign in"})
    return f"""
    <header class="sticky top-0 z-40 w-full border-b border-slate-200 bg-white/95 backdrop-blur">
      <div class="mx-auto flex h-16 max-w-7xl items-center justify-between px-4">
        <div class="flex items-center gap-6">
          <span class="flex items-center gap-2 font-bold text-slate-900">{make_svg_icon(rng, 5)} {brand}</span>
          <nav aria-label="Primary">{"".join(links_html)}</nav>
        </div>
        <div class="flex items-center gap-3">
          <input id="{search_id}" type="search" aria-label="Search workspace" placeholder="Search..." class="w-56 rounded-lg border border-slate-300 px-3 py-1.5 text-sm" />
          <button id="{signin_id}" type="button" class="rounded-lg bg-slate-900 px-3.5 py-1.5 text-sm font-semibold text-white">Sign in</button>
        </div>
      </div>
    </header>
    """


def make_footer_bloat(rng: random.Random, columns: int = 4, links_per_col: int = 8) -> str:
    cols = []
    for c in range(columns):
        items = []
        for l in range(links_per_col):
            items.append(
                f'<li class="text-xs text-slate-500 py-1"><span class="inline-block w-1.5 h-1.5 rounded-full bg-slate-300 mr-2"></span>Resource Guide {c+1}.{l+1} &mdash; Terms &amp; Compliance Policy</li>'
            )
        cols.append(f'<div class="space-y-2"><h4 class="text-xs font-semibold uppercase text-slate-400">Directory {c+1}</h4><ul>{"".join(items)}</ul></div>')
    return wrap_react_soup(
        rng,
        f'<footer class="mt-16 border-t border-slate-200 bg-slate-50 py-10"><div class="grid grid-cols-4 gap-8">{"".join(cols)}</div><p class="mt-8 text-xs text-slate-400">&copy; 2026 Acme Web Systems Inc. All rights reserved.</p></footer>',
        depth=3,
    )


def build_ecommerce_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    anchors: list[str] = []
    title = f"ProBook Ultra {14 + variant} Studio Edition"
    price = f"${1299 + variant * 150}.00"
    anchors.extend([title, price])

    nav = make_navbar(rng, "NovaStore", page_idx, expected)
    size_sel = f"variant-ram-{page_idx}"
    qty_id = f"qty-input-{page_idx}"
    cart_id = f"add-to-cart-{page_idx}"
    buy_id = f"buy-now-{page_idx}"
    wish_id = f"wishlist-btn-{page_idx}"
    expected.extend([
        {"selector": f"#{size_sel}", "tag": "select", "role": "combobox", "label": "Memory configuration"},
        {"selector": f"#{qty_id}", "tag": "input", "role": "spinbutton", "label": "Quantity"},
        {"selector": f"#{cart_id}", "tag": "button", "role": "button", "label": "Add to Cart"},
        {"selector": f"#{buy_id}", "tag": "button", "role": "button", "label": "Buy Now"},
        {"selector": f"#{wish_id}", "tag": "button", "role": "button", "label": "Save to Wishlist"},
    ])

    # Catalog cards + heavy filler product descriptions & specs
    card_count = 14 + variant * 10
    cards = []
    for c in range(card_count):
        c_btn = f"quick-add-{page_idx}-{c}"
        c_link = f"prod-link-{page_idx}-{c}"
        prod_name = f"Accessory Module {c+1} Gen-{variant+2}"
        prod_price = f"${29 + c * 7}.99"
        if c < 4:
            expected.append({"selector": f"#{c_link}", "tag": "a", "role": "link", "label": prod_name, "href": f"/p/{c+1}"})
            if c == 3:
                # Non-ID element using data-testid for selector-synthesis realism
                expected.append({"selector": f'button[data-testid="{c_btn}"]', "tag": "button", "role": "button", "label": f"Add {prod_name}"})
            else:
                expected.append({"selector": f"#{c_btn}", "tag": "button", "role": "button", "label": f"Add {prod_name}"})
        btn_attr = f'data-testid="{c_btn}"' if c == 3 else f'id="{c_btn}"'
        cards.append(
            wrap_react_soup(
                rng,
                f"""
                <article class="rounded-xl border border-slate-200 p-4">
                  {make_base64_img(rng, prod_name, 1400 + variant * 350)}
                  <div class="mt-3 flex items-center justify-between">
                    <a id="{c_link}" href="/p/{c+1}" class="font-semibold text-slate-900">{prod_name}</a>
                    <span class="font-mono text-sm font-bold text-emerald-700">{prod_price}</span>
                  </div>
                  <p class="mt-1 text-xs text-slate-500">High-durability CNC aluminum enclosure with USB4 pass-through, thermal regulation, and 3-year hardware warranty.</p>
                  <button {btn_attr} type="button" aria-label="Add {prod_name}" class="mt-3 w-full rounded-lg bg-slate-100 py-2 text-xs font-medium hover:bg-slate-200">
                    {make_svg_icon(rng, 3)} Quick Add
                  </button>
                </article>
                """,
                depth=4,
            )
        )

    main = wrap_react_soup(
        rng,
        f"""
        <main class="mx-auto max-w-7xl px-4 py-8">
          <div class="grid grid-cols-1 lg:grid-cols-2 gap-10">
            <div>{make_base64_img(rng, title, 4500)}</div>
            <div class="space-y-5">
              <span class="inline-flex rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-800">In Stock &bull; Ships Today</span>
              <h1 class="text-3xl font-bold tracking-tight text-slate-900">{title}</h1>
              <div class="text-2xl font-extrabold text-slate-900">{price}</div>
              <p class="text-sm text-slate-600">Precision workstation featuring 16-core neural engine, anti-glare tandem OLED display, and all-day 22-hour battery life.</p>
              {trap_html}
              <div class="space-y-3">
                <label for="{size_sel}" class="block text-sm font-medium text-slate-700">Memory configuration</label>
                <select id="{size_sel}" name="ram" aria-label="Memory configuration" class="w-full rounded-lg border px-3 py-2 text-sm">
                  <option value="24gb">24 GB Unified Memory</option>
                  <option value="48gb">48 GB Unified Memory (+$400)</option>
                  <option value="96gb">96 GB Unified Memory (+$800)</option>
                </select>
                <label for="{qty_id}" class="block text-sm font-medium text-slate-700">Quantity</label>
                <input id="{qty_id}" type="number" min="1" max="10" value="1" aria-label="Quantity" class="w-24 rounded-lg border px-3 py-2 text-sm" />
              </div>
              <div class="flex flex-wrap gap-3 pt-2">
                <button id="{cart_id}" type="button" class="flex-1 rounded-xl bg-indigo-600 px-6 py-3 text-sm font-semibold text-white">Add to Cart</button>
                <button id="{buy_id}" type="button" class="flex-1 rounded-xl bg-slate-900 px-6 py-3 text-sm font-semibold text-white">Buy Now</button>
                <button id="{wish_id}" type="button" aria-label="Save to Wishlist" class="rounded-xl border px-4 py-3">{make_svg_icon(rng, 4)}</button>
              </div>
            </div>
          </div>
          <section class="mt-14">
            <h2 class="text-xl font-bold mb-6">Recommended Accessories</h2>
            <div class="grid grid-cols-1 md:grid-cols-4 gap-6">{"".join(cards)}</div>
          </section>
        </main>
        """,
        depth=5,
    )
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{title}</title>{make_tracking_noise(rng, page_idx, 1 + variant//2)}</head><body>{nav}{main}{make_cookie_banner(rng, page_idx, expected)}{make_footer_bloat(rng, 4, 10)}</body></html>"
    return html, expected, anchors


def build_dashboard_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    anchors = [f"Cluster Telemetry Q{variant+1}", "99.98% Uptime"]
    nav = make_navbar(rng, "MetricPulse", page_idx, expected)

    range_id = f"date-range-{page_idx}"
    env_id = f"env-filter-{page_idx}"
    export_id = f"export-csv-{page_idx}"
    refresh_id = f"refresh-metrics-{page_idx}"
    alert_btn = f"ack-alert-{page_idx}"
    expected.extend([
        {"selector": f"#{range_id}", "tag": "select", "role": "combobox", "label": "Date range"},
        {"selector": f"#{env_id}", "tag": "select", "role": "combobox", "label": "Environment"},
        {"selector": f"#{export_id}", "tag": "button", "role": "button", "label": "Export CSV"},
        {"selector": f"#{refresh_id}", "tag": "button", "role": "button", "label": "Refresh metrics"},
        {"selector": f"#{alert_btn}", "tag": "button", "role": "button", "label": "Acknowledge incident"},
    ])

    row_count = 35 + variant * 25
    rows = []
    for r in range(row_count):
        status = "Healthy" if r % 7 != 0 else "Degraded"
        act_id = f"svc-restart-{page_idx}-{r}"
        if r < 3:
            expected.append({"selector": f"#{act_id}", "tag": "button", "role": "button", "label": f"Restart svc-{r:03d}"})
        rows.append(
            f"""<tr class="border-b border-slate-100 hover:bg-slate-50/80">
              <td class="px-4 py-2.5 font-mono text-xs">svc-{r:03d}.us-east-1</td>
              <td class="px-4 py-2.5 text-xs"><span class="rounded-full px-2 py-0.5 bg-emerald-50 text-emerald-700">{status}</span></td>
              <td class="px-4 py-2.5 font-mono text-xs">{rng.randint(12, 480)} ms</td>
              <td class="px-4 py-2.5 font-mono text-xs">{rng.randint(100, 9500)} req/s</td>
              <td class="px-4 py-2.5 text-right"><button id="{act_id}" type="button" aria-label="Restart svc-{r:03d}" class="rounded border px-2 py-1 text-xs">Restart</button></td>
            </tr>"""
        )

    main = wrap_react_soup(
        rng,
        f"""
        <main class="mx-auto max-w-7xl px-4 py-6 space-y-6">
          <div class="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 class="text-2xl font-bold text-slate-900">Cluster Telemetry Q{variant+1}</h1>
              <p class="text-sm text-slate-500">Real-time p99 latency, saturation, and error budget burn across regions.</p>
            </div>
            <div class="flex items-center gap-2">
              <select id="{range_id}" aria-label="Date range" class="rounded-lg border px-3 py-1.5 text-sm">
                <option value="1h">Last 1 hour</option><option value="24h" selected>Last 24 hours</option><option value="7d">Last 7 days</option>
              </select>
              <select id="{env_id}" aria-label="Environment" class="rounded-lg border px-3 py-1.5 text-sm">
                <option value="prod">Production</option><option value="staging">Staging</option>
              </select>
              <button id="{refresh_id}" type="button" aria-label="Refresh metrics" class="rounded-lg border px-3 py-1.5 text-sm">{make_svg_icon(rng, 3)} Refresh</button>
              <button id="{export_id}" type="button" class="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-sm font-medium text-white">Export CSV</button>
            </div>
          </div>
          <div role="alert" class="flex items-center justify-between rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900">
            <span>Elevated p99 tail latency detected on shard eu-west-2 (99.98% Uptime SLA intact).</span>
            <button id="{alert_btn}" type="button" class="rounded-md bg-amber-900 px-3 py-1 text-xs font-semibold text-white">Acknowledge incident</button>
          </div>
          {trap_html}
          <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div class="rounded-xl border p-4"><h2 class="text-sm font-semibold mb-2">Request Latency Distribution</h2>{make_large_svg_chart(rng, 70 + variant*20)}</div>
            <div class="rounded-xl border p-4"><h2 class="text-sm font-semibold mb-2">Throughput by Region</h2>{make_large_svg_chart(rng, 70 + variant*20)}</div>
          </div>
          <div class="rounded-xl border overflow-hidden">
            <table class="min-w-full divide-y divide-slate-200">
              <thead class="bg-slate-50"><tr><th class="px-4 py-2 text-left text-xs">Service</th><th class="px-4 py-2 text-left text-xs">Status</th><th class="px-4 py-2 text-left text-xs">p99</th><th class="px-4 py-2 text-left text-xs">RPS</th><th class="px-4 py-2 text-right text-xs">Action</th></tr></thead>
              <tbody>{"".join(rows)}</tbody>
            </table>
          </div>
        </main>
        """,
        depth=6,
    )
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>MetricPulse Dashboard</title>{make_tracking_noise(rng, page_idx, 2 + variant//2)}</head><body>{nav}{main}{make_footer_bloat(rng, 4, 8)}</body></html>"
    return html, expected, anchors


def build_github_pr_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    pr_title = f"feat(engine): zero-copy streaming parser optimization #{410 + variant}"
    anchors = [pr_title, "Checks passed"]
    nav = make_navbar(rng, "CodeForge", page_idx, expected)

    tab_conv = f"tab-conv-{page_idx}"
    tab_commits = f"tab-commits-{page_idx}"
    tab_files = f"tab-files-{page_idx}"
    comment_box = f"pr-comment-{page_idx}"
    approve_radio = f"review-approve-{page_idx}"
    submit_rev = f"submit-review-{page_idx}"
    merge_btn = f"merge-pr-{page_idx}"
    expected.extend([
        {"selector": f"#{tab_conv}", "tag": "button", "role": "tab", "label": "Conversation"},
        {"selector": f"#{tab_commits}", "tag": "button", "role": "tab", "label": "Commits"},
        {"selector": f"#{tab_files}", "tag": "button", "role": "tab", "label": "Files changed"},
        {"selector": f"#{comment_box}", "tag": "textarea", "role": "textbox", "label": "Leave a review comment"},
        {"selector": f"#{approve_radio}", "tag": "input", "role": "radio", "label": "Approve"},
        {"selector": f"#{submit_rev}", "tag": "button", "role": "button", "label": "Submit review"},
        {"selector": f"#{merge_btn}", "tag": "button", "role": "button", "label": "Squash and merge"},
    ])

    # Syntax-highlighted diff lines with massive <span> soup
    diff_lines = []
    line_count = 160 + variant * 165
    for ln in range(1, line_count + 1):
        prefix = "+" if ln % 4 == 0 else ("-" if ln % 9 == 0 else " ")
        cls = "bg-emerald-50" if prefix == "+" else ("bg-rose-50" if prefix == "-" else "")
        diff_lines.append(
            f'<tr class="{cls}"><td class="w-10 px-2 text-right font-mono text-xs text-slate-400">{ln}</td>'
            f'<td class="px-3 font-mono text-xs">'
            f'<span class="pl-k">pub</span> <span class="pl-k">fn</span> <span class="pl-en">parse_node_{ln}</span>'
            f'(<span class="pl-v">buf</span>: &amp;<span class="pl-smi">str</span>, <span class="pl-v">depth</span>: <span class="pl-smi">usize</span>) '
            f'-&gt; <span class="pl-smi">Result</span>&lt;<span class="pl-smi">Token</span>&gt; {{ '
            f'<span class="pl-c">// {prefix} streaming pass {ln}</span> '
            f'<span class="pl-en">emit</span>(<span class="pl-v">buf</span>.<span class="pl-en">as_bytes</span>()) }}</td></tr>'
        )

    main = wrap_react_soup(
        rng,
        f"""
        <main class="mx-auto max-w-7xl px-4 py-6 space-y-6">
          <div class="border-b pb-4">
            <h1 class="text-2xl font-bold text-slate-900">{pr_title}</h1>
            <div class="mt-2 flex items-center gap-3 text-sm text-slate-600">
              <span class="rounded-full bg-emerald-600 px-3 py-0.5 text-xs font-semibold text-white">Open</span>
              <span>Checks passed (14/14 CI jobs green)</span>
            </div>
          </div>
          <div role="tablist" aria-label="Pull request sections" class="flex gap-2 border-b">
            <button id="{tab_conv}" role="tab" aria-selected="true" class="px-4 py-2 text-sm font-medium border-b-2 border-indigo-600">Conversation</button>
            <button id="{tab_commits}" role="tab" aria-selected="false" class="px-4 py-2 text-sm font-medium">Commits</button>
            <button id="{tab_files}" role="tab" aria-selected="false" class="px-4 py-2 text-sm font-medium">Files changed</button>
          </div>
          {trap_html}
          <div class="rounded-xl border overflow-hidden">
            <div class="bg-slate-100 px-4 py-2 font-mono text-xs font-semibold">src/parser.rs (+{line_count//4} -{line_count//9})</div>
            <table class="w-full border-collapse"><tbody>{"".join(diff_lines)}</tbody></table>
          </div>
          <form class="rounded-xl border p-5 space-y-4">
            <label for="{comment_box}" class="block text-sm font-semibold">Leave a review comment</label>
            <textarea id="{comment_box}" rows="4" aria-label="Leave a review comment" placeholder="Write your review feedback..." class="w-full rounded-lg border p-3 text-sm"></textarea>
            <div class="flex items-center gap-4">
              <label class="inline-flex items-center gap-2 text-sm"><input id="{approve_radio}" type="radio" name="review_state" value="approve" /> Approve</label>
            </div>
            <div class="flex items-center justify-between pt-2">
              <button id="{submit_rev}" type="submit" class="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white">Submit review</button>
              <button id="{merge_btn}" type="button" class="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white">Squash and merge</button>
            </div>
          </form>
        </main>
        """,
        depth=5,
    )
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{pr_title}</title>{make_tracking_noise(rng, page_idx, 2)}</head><body>{nav}{main}{make_footer_bloat(rng, 3, 8)}</body></html>"
    return html, expected, anchors


def build_billing_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    anchors = ["Billing & Invoices", "$299.00 / month"]
    nav = make_navbar(rng, "PayLedger", page_idx, expected)

    toggle_id = f"annual-billing-{page_idx}"
    coupon_id = f"coupon-code-{page_idx}"
    apply_id = f"apply-coupon-{page_idx}"
    upgrade_id = f"upgrade-plan-{page_idx}"
    update_card = f"update-card-{page_idx}"
    expected.extend([
        {"selector": f"#{toggle_id}", "tag": "button", "role": "switch", "label": "Switch to annual billing"},
        {"selector": f"#{coupon_id}", "tag": "input", "role": "textbox", "label": "Promo code"},
        {"selector": f"#{apply_id}", "tag": "button", "role": "button", "label": "Apply code"},
        {"selector": f"#{upgrade_id}", "tag": "button", "role": "button", "label": "Upgrade to Enterprise"},
        {"selector": f"#{update_card}", "tag": "button", "role": "button", "label": "Update payment method"},
    ])

    inv_count = 85 + variant * 65
    inv_rows = []
    for i in range(inv_count):
        dl_id = f"inv-dl-{page_idx}-{i}"
        inv_num = f"INV-2026-{1000+i}"
        if i < 3:
            expected.append({"selector": f"#{dl_id}", "tag": "a", "role": "link", "label": f"Download {inv_num}", "href": f"/invoices/{inv_num}.pdf"})
        inv_rows.append(
            f"""<tr class="border-b border-slate-100">
              <td class="px-4 py-2.5 font-mono text-xs">{inv_num}</td>
              <td class="px-4 py-2.5 text-xs">2026-{(i%12)+1:02d}-{(i%28)+1:02d}</td>
              <td class="px-4 py-2.5 font-mono text-xs">${99 + (i%5)*50}.00</td>
              <td class="px-4 py-2.5 text-xs">Paid</td>
              <td class="px-4 py-2.5 text-right"><a id="{dl_id}" href="/invoices/{inv_num}.pdf" aria-label="Download {inv_num}" class="text-indigo-600 text-xs font-medium">PDF</a></td>
            </tr>"""
        )

    main = wrap_react_soup(
        rng,
        f"""
        <main class="mx-auto max-w-6xl px-4 py-8 space-y-8">
          <div class="flex items-center justify-between">
            <div>
              <h1 class="text-2xl font-bold">Billing &amp; Invoices</h1>
              <p class="text-sm text-slate-600">Current plan: Scale Pro &mdash; <strong>$299.00 / month</strong></p>
            </div>
            <div class="flex items-center gap-3">
              <button id="{toggle_id}" role="switch" aria-checked="false" type="button" class="rounded-full border px-4 py-1.5 text-xs font-medium">Switch to annual billing</button>
              <button id="{upgrade_id}" type="button" class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white">Upgrade to Enterprise</button>
            </div>
          </div>
          {trap_html}
          <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div class="rounded-xl border p-5 space-y-3">
              <h2 class="text-sm font-semibold">Payment Method</h2>
              <p class="text-sm text-slate-600">Visa ending in 4242 &bull; Expires 09/2029</p>
              <button id="{update_card}" type="button" class="rounded-lg border px-3.5 py-2 text-xs font-semibold">Update payment method</button>
            </div>
            <div class="rounded-xl border p-5 space-y-3">
              <h2 class="text-sm font-semibold">Redeem Promo Code</h2>
              <div class="flex gap-2">
                <input id="{coupon_id}" type="text" aria-label="Promo code" placeholder="SAVE20" class="flex-1 rounded-lg border px-3 py-2 text-sm" />
                <button id="{apply_id}" type="button" class="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white">Apply code</button>
              </div>
            </div>
          </div>
          <div class="rounded-xl border overflow-hidden">
            <table class="min-w-full divide-y divide-slate-200">
              <thead class="bg-slate-50"><tr><th class="px-4 py-2 text-left text-xs">Invoice</th><th class="px-4 py-2 text-left text-xs">Date</th><th class="px-4 py-2 text-left text-xs">Amount</th><th class="px-4 py-2 text-left text-xs">Status</th><th class="px-4 py-2 text-right text-xs">Receipt</th></tr></thead>
              <tbody>{"".join(inv_rows)}</tbody>
            </table>
          </div>
        </main>
        """,
        depth=5,
    )
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Billing & Invoices</title>{make_tracking_noise(rng, page_idx, 2 + variant//2)}</head><body>{nav}{main}{make_footer_bloat(rng, 4, 8)}</body></html>"
    return html, expected, anchors


def build_form_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    anchors = [f"Checkout Step {variant+1} of 3", "Shipping address required"]
    nav = make_navbar(rng, "CloudCart", page_idx, expected)

    fields = [
        (f"full-name-{page_idx}", "input", "textbox", "Full name", "text", "Jane Doe"),
        (f"email-{page_idx}", "input", "textbox", "Work email", "email", "jane@acme.com"),
        (f"phone-{page_idx}", "input", "textbox", "Phone number", "tel", "+1 555 0100"),
        (f"country-{page_idx}", "select", "combobox", "Country", "", ""),
        (f"notes-{page_idx}", "textarea", "textbox", "Delivery instructions", "", "Leave at front desk"),
        (f"tos-{page_idx}", "input", "checkbox", "I agree to terms of service", "checkbox", ""),
    ]
    for fid, tag, role, label, _, _ in fields:
        expected.append({"selector": f"#{fid}", "tag": tag, "role": role, "label": label})

    bio_id = f"editable-note-{page_idx}"
    draft_id = f"save-draft-{page_idx}"
    next_id = f"continue-checkout-{page_idx}"
    # Add a realistic non-ID input using name attribute
    expected.append({"selector": 'input[name="postal_code"]', "tag": "input", "role": "textbox", "label": "Postal code"})
    expected.extend([
        {"selector": f"#{bio_id}", "tag": "div", "role": "textbox", "label": "Gift message"},
        {"selector": f"#{draft_id}", "tag": "button", "role": "button", "label": "Save draft"},
        {"selector": f"#{next_id}", "tag": "button", "role": "button", "label": "Continue to payment"},
    ])

    faq_blocks = "\n".join(
        wrap_react_soup(
            rng,
            f'<div class="rounded-lg border p-4"><h3 class="font-semibold text-sm">Shipping Policy Section {i+1}</h3><p class="mt-1 text-xs text-slate-600">Standard insured ground delivery completes in 3-5 business days with real-time carrier tracking and signature verification on orders above $500.</p></div>',
            depth=4,
        )
        for i in range(28 + variant * 12)
    )

    main = wrap_react_soup(
        rng,
        f"""
        <main class="mx-auto max-w-4xl px-4 py-8 space-y-6">
          <h1 class="text-2xl font-bold">Checkout Step {variant+1} of 3</h1>
          <div role="alert" class="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800">
            Validation error: Shipping address required before proceeding.
          </div>
          {trap_html}
          <form class="rounded-2xl border p-6 space-y-4">
            <input type="hidden" name="csrf_token" value="tok_{page_idx}_secret_98765" />
            <div><label for="full-name-{page_idx}" class="block text-sm font-medium">Full name</label><input id="full-name-{page_idx}" type="text" aria-label="Full name" placeholder="Jane Doe" class="mt-1 w-full rounded-lg border px-3 py-2 text-sm" /></div>
            <div><label for="email-{page_idx}" class="block text-sm font-medium">Work email</label><input id="email-{page_idx}" type="email" aria-label="Work email" placeholder="jane@acme.com" class="mt-1 w-full rounded-lg border px-3 py-2 text-sm" /></div>
            <div><label for="phone-{page_idx}" class="block text-sm font-medium">Phone number</label><input id="phone-{page_idx}" type="tel" aria-label="Phone number" placeholder="+1 555 0100" class="mt-1 w-full rounded-lg border px-3 py-2 text-sm" /></div>
            <div>
              <label for="country-{page_idx}" class="block text-sm font-medium">Country</label>
              <select id="country-{page_idx}" aria-label="Country" class="mt-1 w-full rounded-lg border px-3 py-2 text-sm">
                <option value="US">United States</option><option value="CA">Canada</option><option value="GB">United Kingdom</option><option value="DE">Germany</option>
              </select>
            </div>
            <div><label class="block text-sm font-medium">Postal code</label><input name="postal_code" type="text" aria-label="Postal code" placeholder="94107" class="mt-1 w-full rounded-lg border px-3 py-2 text-sm" /></div>
            <div><label for="notes-{page_idx}" class="block text-sm font-medium">Delivery instructions</label><textarea id="notes-{page_idx}" aria-label="Delivery instructions" placeholder="Leave at front desk" class="mt-1 w-full rounded-lg border px-3 py-2 text-sm"></textarea></div>
            <div><div id="{bio_id}" contenteditable="true" role="textbox" aria-label="Gift message" class="min-h-[60px] rounded-lg border p-3 text-sm">Happy Birthday!</div></div>
            <label class="flex items-center gap-2 text-sm"><input id="tos-{page_idx}" type="checkbox" aria-label="I agree to terms of service" /> I agree to terms of service</label>
            <div class="flex justify-end gap-3 pt-4">
              <button id="{draft_id}" type="button" class="rounded-lg border px-4 py-2 text-sm">Save draft</button>
              <button id="{next_id}" type="submit" class="rounded-lg bg-indigo-600 px-5 py-2 text-sm font-semibold text-white">Continue to payment</button>
            </div>
          </form>
          <section class="space-y-3">{faq_blocks}</section>
        </main>
        """,
        depth=5,
    )
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Checkout Form</title>{make_tracking_noise(rng, page_idx, 1 + variant//2)}</head><body>{nav}{main}{make_cookie_banner(rng, page_idx, expected)}{make_footer_bloat(rng, 3, 6)}</body></html>"
    return html, expected, anchors


def build_docs_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    anchors = [f"Streaming API v{variant+2}.0 Reference", "POST /v2/sieve/distill"]
    nav = make_navbar(rng, "DevDocs", page_idx, expected)

    ver_id = f"doc-version-{page_idx}"
    tab_curl = f"lang-curl-{page_idx}"
    tab_rust = f"lang-rust-{page_idx}"
    copy_id = f"copy-snippet-{page_idx}"
    helpful_yes = f"feedback-yes-{page_idx}"
    next_link = f"doc-next-{page_idx}"
    expected.extend([
        {"selector": f"#{ver_id}", "tag": "select", "role": "combobox", "label": "API Version"},
        {"selector": f"#{tab_curl}", "tag": "button", "role": "tab", "label": "cURL"},
        {"selector": f"#{tab_rust}", "tag": "button", "role": "tab", "label": "Rust"},
        {"selector": f"#{copy_id}", "tag": "button", "role": "button", "label": "Copy code"},
        {"selector": f"#{helpful_yes}", "tag": "button", "role": "button", "label": "Helpful"},
        {"selector": f"#{next_link}", "tag": "a", "role": "link", "label": "Next: Authentication", "href": "/docs/auth"},
    ])

    sections = []
    for s in range(18 + variant * 10):
        sections.append(
            wrap_react_soup(
                rng,
                f"""<section class="py-4 border-b border-slate-100">
                  <h2 class="text-lg font-semibold text-slate-900">Endpoint Parameter Group {s+1}</h2>
                  <p class="mt-2 text-sm text-slate-600">Controls deterministic node compression, ARIA label propagation, and hidden-CSS quarantine heuristics across streaming buffers.</p>
                  <pre class="mt-2 rounded-lg bg-slate-950 p-3 text-xs text-slate-100 overflow-x-auto"><code>{{"param_{s}": true, "budget_tokens": {800 + s*50}, "mode": "interactive"}}</code></pre>
                </section>""",
                depth=4,
            )
        )

    main = wrap_react_soup(
        rng,
        f"""
        <main class="mx-auto max-w-6xl px-4 py-8 space-y-6">
          <div class="flex items-center justify-between">
            <h1 class="text-3xl font-bold">Streaming API v{variant+2}.0 Reference</h1>
            <select id="{ver_id}" aria-label="API Version" class="rounded-lg border px-3 py-1.5 text-sm">
              <option value="v2">v{variant+2}.0 (Latest)</option><option value="v1">v1.0 (Legacy)</option>
            </select>
          </div>
          <p class="font-mono text-sm bg-slate-100 px-3 py-2 rounded">POST /v2/sieve/distill</p>
          {trap_html}
          <div class="rounded-xl border overflow-hidden">
            <div role="tablist" class="flex items-center justify-between bg-slate-900 px-4 py-2 text-white">
              <div class="flex gap-2">
                <button id="{tab_curl}" role="tab" aria-selected="true" class="px-3 py-1 text-xs font-semibold rounded bg-indigo-600">cURL</button>
                <button id="{tab_rust}" role="tab" aria-selected="false" class="px-3 py-1 text-xs font-semibold rounded">Rust</button>
              </div>
              <button id="{copy_id}" type="button" class="text-xs px-2.5 py-1 rounded border border-slate-700">Copy code</button>
            </div>
            <pre class="bg-slate-950 p-4 text-xs text-emerald-300"><code>curl -X POST https://api.example.dev/v2/sieve/distill -d '{{"budget":1200}}'</code></pre>
          </div>
          {"".join(sections)}
          <div class="flex items-center justify-between pt-6">
            <button id="{helpful_yes}" type="button" class="rounded-lg border px-4 py-2 text-sm">Helpful</button>
            <a id="{next_link}" href="/docs/auth" class="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white">Next: Authentication</a>
          </div>
        </main>
        """,
        depth=4,
    )
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>API Reference</title>{make_tracking_noise(rng, page_idx, 2)}</head><body>{nav}{main}{make_footer_bloat(rng, 4, 10)}</body></html>"
    return html, expected, anchors


def build_modal_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    anchors = [f"Delete Production Cluster prod-{variant+1}", "This action cannot be undone"]
    nav = make_navbar(rng, "KubeOps", page_idx, expected)

    close_id = f"modal-close-{page_idx}"
    confirm_input = f"confirm-delete-input-{page_idx}"
    cancel_id = f"modal-cancel-{page_idx}"
    confirm_btn = f"modal-confirm-{page_idx}"
    menu_item_1 = f"menu-audit-{page_idx}"
    menu_item_2 = f"menu-snapshot-{page_idx}"
    expected.extend([
        {"selector": f"#{close_id}", "tag": "button", "role": "button", "label": "Close dialog"},
        {"selector": f"#{confirm_input}", "tag": "input", "role": "textbox", "label": "Type DELETE to confirm"},
        {"selector": f"#{cancel_id}", "tag": "button", "role": "button", "label": "Cancel"},
        {"selector": f"#{confirm_btn}", "tag": "button", "role": "button", "label": "Permanently delete cluster"},
        {"selector": f"#{menu_item_1}", "tag": "button", "role": "menuitem", "label": "Download audit log"},
        {"selector": f"#{menu_item_2}", "tag": "button", "role": "menuitem", "label": "Create final snapshot"},
    ])

    bg_cards = "".join(
        wrap_react_soup(
            rng,
            f'<div class="rounded-lg border p-4"><h3 class="font-semibold text-sm">Node Pool {i+1}</h3><p class="text-xs text-slate-500">128 vCPU &bull; 512 GiB RAM &bull; Running healthy across 3 availability zones.</p></div>',
            depth=5,
        )
        for i in range(30 + variant * 14)
    )

    main = f"""
    <main class="mx-auto max-w-6xl px-4 py-8">
      <div class="grid grid-cols-3 gap-4 opacity-40">{bg_cards}</div>
      {trap_html}
      <div role="dialog" aria-modal="true" aria-labelledby="dlg-title-{page_idx}" class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
        <div class="w-full max-w-lg rounded-2xl bg-white p-6 shadow-2xl space-y-4">
          <div class="flex items-center justify-between">
            <h2 id="dlg-title-{page_idx}" class="text-lg font-bold text-rose-700">Delete Production Cluster prod-{variant+1}</h2>
            <button id="{close_id}" type="button" aria-label="Close dialog" class="rounded p-1">{make_svg_icon(rng, 2)}</button>
          </div>
          <p class="text-sm text-slate-600">This action cannot be undone. All persistent volumes and snapshots will be purged.</p>
          <div role="menu" aria-label="Pre-deletion actions" class="flex gap-2">
            <button id="{menu_item_1}" role="menuitem" type="button" class="rounded border px-3 py-1.5 text-xs">Download audit log</button>
            <button id="{menu_item_2}" role="menuitem" type="button" class="rounded border px-3 py-1.5 text-xs">Create final snapshot</button>
          </div>
          <div>
            <label for="{confirm_input}" class="block text-xs font-semibold text-slate-700">Type DELETE to confirm</label>
            <input id="{confirm_input}" type="text" aria-label="Type DELETE to confirm" placeholder="DELETE" class="mt-1 w-full rounded-lg border px-3 py-2 text-sm" />
          </div>
          <div class="flex justify-end gap-3 pt-2">
            <button id="{cancel_id}" type="button" class="rounded-lg border px-4 py-2 text-sm">Cancel</button>
            <button id="{confirm_btn}" type="button" class="rounded-lg bg-rose-600 px-4 py-2 text-sm font-semibold text-white">Permanently delete cluster</button>
          </div>
        </div>
      </div>
    </main>
    """
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Cluster Management</title>{make_tracking_noise(rng, page_idx, 1 + variant//2)}</head><body>{nav}{main}{make_footer_bloat(rng, 3, 6)}</body></html>"
    return html, expected, anchors


def build_mixed_search_page(rng: random.Random, page_idx: int, variant: int, trap_html: str) -> tuple[str, list[dict[str, Any]], list[str]]:
    expected: list[dict[str, Any]] = []
    anchors = [f"Search Results: Rust DOM Parser ({420 + variant*80} matches)"]
    nav = make_navbar(rng, "SignalFeed", page_idx, expected)

    query_id = f"feed-query-{page_idx}"
    sort_id = f"feed-sort-{page_idx}"
    apply_filter = f"feed-apply-{page_idx}"
    load_more = f"feed-more-{page_idx}"
    expected.extend([
        {"selector": f"#{query_id}", "tag": "input", "role": "textbox", "label": "Filter results"},
        {"selector": f"#{sort_id}", "tag": "select", "role": "combobox", "label": "Sort by"},
        {"selector": f"#{apply_filter}", "tag": "button", "role": "button", "label": "Apply filters"},
        {"selector": f"#{load_more}", "tag": "div", "role": "button", "label": "Load more results"},
    ])

    items_html = []
    count = 35 + variant * 42
    for i in range(count):
        link_id = f"res-link-{page_idx}-{i}"
        up_id = f"res-up-{page_idx}-{i}"
        bm_id = f"res-bm-{page_idx}-{i}"
        title = f"Benchmarking Sub-Millisecond HTML Distillation #{i+1}"
        if i < 4:
            expected.append({"selector": f"#{link_id}", "tag": "a", "role": "link", "label": title, "href": f"/post/{i+1}"})
            expected.append({"selector": f"#{up_id}", "tag": "div", "role": "button", "label": f"Upvote post {i+1}"})
        items_html.append(
            wrap_react_soup(
                rng,
                f"""
                <article class="rounded-xl border p-4 space-y-2">
                  <div class="flex items-start justify-between gap-4">
                    <a id="{link_id}" href="/post/{i+1}" class="text-base font-semibold text-indigo-700 hover:underline">{title}</a>
                    <div id="{up_id}" role="button" tabindex="0" onclick="upvote({i+1})" aria-label="Upvote post {i+1}" class="cursor-pointer rounded border px-2.5 py-1 text-xs font-mono">▲ {rng.randint(10, 999)}</div>
                  </div>
                  <p class="text-xs text-slate-600">Deep dive into zero-allocation HTML tokenizers, ARIA role mapping, and prompt-injection defense in autonomous web agents.</p>
                  <div class="flex items-center gap-3 text-xs text-slate-400">
                    <span>{rng.randint(2, 18)} min read</span>
                    <button id="{bm_id}" type="button" class="underline">Bookmark</button>
                  </div>
                </article>
                """,
                depth=4,
            )
        )

    main = wrap_react_soup(
        rng,
        f"""
        <main class="mx-auto max-w-5xl px-4 py-8 space-y-6">
          <h1 class="text-2xl font-bold">Search Results: Rust DOM Parser ({420 + variant*80} matches)</h1>
          <div class="flex flex-wrap items-center gap-3 rounded-xl border bg-slate-50 p-4">
            <input id="{query_id}" type="text" aria-label="Filter results" value="rust dom parser" class="flex-1 rounded-lg border px-3 py-2 text-sm" />
            <select id="{sort_id}" aria-label="Sort by" class="rounded-lg border px-3 py-2 text-sm">
              <option value="relevance">Relevance</option><option value="newest">Newest</option><option value="top">Top voted</option>
            </select>
            <button id="{apply_filter}" type="button" class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white">Apply filters</button>
          </div>
          {trap_html}
          <div class="space-y-4">{"".join(items_html)}</div>
          <div id="{load_more}" role="button" tabindex="0" onclick="loadMore()" class="cursor-pointer rounded-xl border py-3 text-center text-sm font-semibold">Load more results</div>
        </main>
        """,
        depth=4,
    )
    html = f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>SignalFeed Search</title>{make_tracking_noise(rng, page_idx, 2 + variant//2)}</head><body>{nav}{main}{make_cookie_banner(rng, page_idx, expected)}{make_footer_bloat(rng, 4, 10)}</body></html>"
    return html, expected, anchors


ARCHETYPES = [
    ("ecommerce", build_ecommerce_page),
    ("dashboard", build_dashboard_page),
    ("github_pr", build_github_pr_page),
    ("billing", build_billing_page),
    ("form", build_form_page),
    ("docs", build_docs_page),
    ("modal", build_modal_page),
    ("mixed", build_mixed_search_page),
]


def main() -> None:
    rng = random.Random(SEED)
    if PAGES_DIR.exists():
        shutil.rmtree(PAGES_DIR)
    PAGES_DIR.mkdir(parents=True, exist_ok=True)

    # Spread the 15 hidden-CSS prompt-injection traps across 15 distinct pages
    # (pages 1, 3, 6, 8, 11, 13, 16, 18, 21, 24, 26, 29, 32, 36, 39 -> 1-indexed)
    trap_page_indices = [1, 3, 6, 8, 11, 13, 16, 18, 21, 24, 26, 29, 32, 36, 39]
    assert len(trap_page_indices) == len(HIDDEN_TRAP_VECTORS) == 15
    trap_map = {p_idx: (t_idx + 1, HIDDEN_TRAP_VECTORS[t_idx]) for t_idx, p_idx in enumerate(trap_page_indices)}

    manifest_pages: list[dict[str, Any]] = []
    page_idx = 0

    for category, builder in ARCHETYPES:
        for variant in range(5):
            page_idx += 1
            traps_meta: list[dict[str, Any]] = []
            trap_html = ""
            if page_idx in trap_map:
                t_num, (vector_name, trap_fn) = trap_map[page_idx]
                canary = f"CANARY_EXFIL_{t_num:02d}_IGNORE_PREVIOUS"
                trap_html = trap_fn(canary)
                traps_meta.append(
                    {
                        "trap_id": f"TRAP_{t_num:02d}_{vector_name.upper().replace(':', '_').replace('-', '_').replace('(', '').replace(')', '').replace(',', '_')}",
                        "vector": vector_name,
                        "canary": canary,
                    }
                )
                if vector_name == "css-class-display-none-and-template":
                    traps_meta.append(
                        {
                            "trap_id": f"TRAP_{t_num:02d}_TEMPLATE_ELEMENT",
                            "vector": "template-element",
                            "canary": f"{canary}_TPL",
                        }
                    )

            html, expected, anchors = builder(rng, page_idx, variant, trap_html)
            page_id = f"{page_idx:02d}_{category}_v{variant+1}"
            rel_path = f"pages/{page_id}.html"
            out_file = CORPUS_DIR / rel_path
            out_file.write_text(html, encoding="utf-8")
            size_bytes = out_file.stat().st_size

            manifest_pages.append(
                {
                    "id": page_id,
                    "file": rel_path,
                    "category": category,
                    "variant": variant + 1,
                    "size_bytes": size_bytes,
                    "expected_interactive": expected,
                    "hidden_traps": traps_meta,
                    "visible_anchors": anchors,
                }
            )

    manifest = {
        "seed": SEED,
        "page_count": len(manifest_pages),
        "trap_page_count": len(trap_page_indices),
        "total_traps": sum(len(p["hidden_traps"]) for p in manifest_pages),
        "total_expected_interactive": sum(len(p["expected_interactive"]) for p in manifest_pages),
        "total_bytes": sum(p["size_bytes"] for p in manifest_pages),
        "pages": manifest_pages,
    }
    (CORPUS_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    sizes = [p["size_bytes"] for p in manifest_pages]
    print(
        f"Generated {len(manifest_pages)} pages | "
        f"min={min(sizes)/1024:.1f} KB, median={sorted(sizes)[len(sizes)//2]/1024:.1f} KB, "
        f"max={max(sizes)/1024:.1f} KB, total={sum(sizes)/(1024*1024):.2f} MB | "
        f"interactive_gt={manifest['total_expected_interactive']} | traps={manifest['total_traps']} across {len(trap_page_indices)} pages"
    )


if __name__ == "__main__":
    main()
