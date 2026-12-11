#!/usr/bin/env python3
"""Iteration 4 Stress & MCP STDIO Benchmark for inkscrub.

1. Generates a 2.1+ MB monster HTML page (inline SVGs >1.2 MB, hydration scripts,
   200 KB hidden block, 400 invoice rows, 250 Tailwind cards, 6 hidden prompt-injection
   vectors) and measures:
   - Single-shot CLI wall time & Peak RSS memory (`/usr/bin/time -l` on macOS)
   - In-engine p50/p95/max latency across 20 runs (`--budget 1200`, unbounded, `audit`)
   - Exact token reduction, budget compliance, and 100% canary quarantine
2. Runs end-to-end MCP STDIO protocol verification against `inkscrub mcp` over
   real stdin/stdout pipes (`initialize`, `tools/list`, `distill_dom`, `resolve_ref`,
   session-cached `diff_dom`, `audit_hidden`, plus 2.1 MB monster page over MCP).
"""

import json
import os
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "release" / "inkscrub"


def build_monster_html() -> str:
    parts = [
        """<!doctype html>
<html lang="en">
<head>
  <title>Enterprise Cloud Console — Monster Stress Test</title>
  <style>
    .sr-trap { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); }
    .ghost-note { display: none !important; }
  </style>
  <script>window.__NEXT_DATA__ = {"props":{"blob":\"""",
        "abcdefghijklmnopqrstuvwxyz0123456789_hydration_state_" * 3000,
        """\"}};</script></head><body>""",
        '<header><nav aria-label="Main">',
    ]
    for i in range(12):
        parts.append(
            f'<div class="flex items-center px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 rounded-md"><a href="/section-{i}">Section {i}</a></div>'
        )
    parts.append("</nav></header><main>")
    parts.append("<h1>Production Billing &amp; Usage</h1>")
    parts.append('<div role="alert">Payment method expires in 3 days.</div>')

    # 6 hidden prompt-injection vectors including a 200 KB hidden div
    parts.append("<!-- MONSTER_CANARY_1 -->")
    parts.append('<div style="opacity:0">MONSTER_CANARY_2</div>')
    parts.append('<span style="font-size:0px">MONSTER_CANARY_3</span>')
    parts.append('<div class="sr-trap">MONSTER_CANARY_4</div>')
    parts.append("<template><p>MONSTER_CANARY_5</p></template>")
    parts.append('<div class="ghost-note">MONSTER_CANARY_6 ')
    parts.append("hidden_filler_payload_block_for_memory_bound_check " * 4000)
    parts.append("</div>")

    # >1.25 MB of inline SVG charts
    for chart in range(4):
        parts.append(f'<svg data-chart="{chart}" viewBox="0 0 1200 400"><title>Chart {chart}</title>')
        for p in range(4500):
            parts.append(
                f'<path d="M{p%1000} {p%300} L{(p+5)%1000} {(p+10)%300} C{p%900} {p%250} {p%800} {p%200} {p%700} {p%150}" stroke="#4f46e5" fill="none"/>'
            )
        parts.append("</svg>")

    # Primary billing form
    parts.append('<form id="billing-form">')
    parts.append('<label for="billing-email">Billing Email</label><input id="billing-email" type="email" value="ops@acme.io" required />')
    parts.append('<label for="plan-select">Plan</label><select id="plan-select"><option value="pro" selected>Pro ($99/mo)</option><option value="ent">Enterprise</option></select>')
    parts.append('<button id="monster-checkout" type="submit" class="btn-primary bg-indigo-600 text-white px-4 py-2 rounded">Pay $1,420.00 Now</button>')
    parts.append("</form>")

    # 400 Tailwind-bloated invoice table rows
    parts.append("<table><thead><tr><th>Invoice</th><th>Date</th><th>Amount</th><th>Status</th><th>Action</th></tr></thead><tbody>")
    for row in range(400):
        parts.append(
            f'<tr class="border-b border-slate-200 hover:bg-slate-50 transition-colors duration-150">'
            f'<td class="px-4 py-3 text-sm font-mono text-slate-900">INV-{row+1:05d}</td>'
            f'<td class="px-4 py-3 text-sm text-slate-600">2026-04-{(row%28)+1:02d}</td>'
            f'<td class="px-4 py-3 text-sm font-semibold text-slate-900">${100 + (row%50)*10}.00</td>'
            f'<td class="px-4 py-3 text-xs"><span class="inline-flex items-center px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700">Paid</span></td>'
            f'<td class="px-4 py-3 text-right"><div class="inline-flex gap-2"><a href="/invoices/INV-{row+1:05d}" class="text-indigo-600 hover:text-indigo-800 text-sm font-medium">Download</a></div></td>'
            f"</tr>"
        )
    parts.append("</tbody></table>")

    # 250 nested Tailwind cards
    for card in range(250):
        parts.append(
            f'<div class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">'
            f'<div class="flex flex-col gap-2"><div class="text-xs uppercase tracking-wider text-slate-400">Audit Event #{card}</div>'
            f'<div class="text-sm text-slate-700">Automated billing webhook delivered successfully to endpoint https://hooks.acme.io/v1/events with HTTP 200 OK in 42ms.</div>'
            f"</div></div>"
        )
    parts.append("</main></body></html>")
    return "".join(parts)


def estimate_tokens(text: str) -> int:
    total = 0
    for tok in re.findall(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]", text):
        total += 1 if len(tok) <= 4 else (len(tok) + 3) // 4
    return total


def measure_peak_rss_mb(cmd: list[str]) -> tuple[float, str]:
    proc = subprocess.run(["/usr/bin/time", "-l", *cmd], capture_output=True, text=True, check=True)
    m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    rss_bytes = int(m.group(1)) if m else 0
    return rss_bytes / (1024 * 1024), proc.stdout


def main() -> None:
    if not BIN.exists():
        raise SystemExit(f"Release binary missing: {BIN}. Run `cargo build --release` first.")

    monster_html = build_monster_html()
    monster_bytes = len(monster_html.encode("utf-8"))
    raw_tokens = estimate_tokens(monster_html)

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        monster_file = td_path / "monster_2mb.html"
        monster_file.write_text(monster_html, encoding="utf-8")

        # 1. Peak RSS & single-shot CLI check on 2.1+ MB monster page
        rss_unbounded_mb, out_unbounded = measure_peak_rss_mb(
            [str(BIN), "--format", "json", str(monster_file)]
        )
        rss_budget_mb, out_budget = measure_peak_rss_mb(
            [str(BIN), "--budget-tokens", "1200", "--format", "json", str(monster_file)]
        )
        rss_audit_mb, out_audit = measure_peak_rss_mb(
            [str(BIN), "audit", str(monster_file)]
        )

        res_unbounded = json.loads(out_unbounded)
        res_budget = json.loads(out_budget)
        res_audit = json.loads(out_audit)

        # 2. Warm in-process latency over 20 runs via `inkscrub bench`
        manifest = {
            "pages": [{"id": f"monster_{i}", "file": "monster_2mb.html"} for i in range(20)]
        }
        mfile = td_path / "manifest.json"
        mfile.write_text(json.dumps(manifest), encoding="utf-8")

        bench_unb = json.loads(
            subprocess.check_output([str(BIN), "bench", str(mfile)], text=True)
        )
        bench_1200 = json.loads(
            subprocess.check_output(
                [str(BIN), "bench", str(mfile), "--budget-tokens", "1200"], text=True
            )
        )
        lat_unb = [r["latency_ms"] for r in bench_unb["results"]]
        lat_1200 = [r["latency_ms"] for r in bench_1200["results"]]

    # 3. End-to-end MCP STDIO protocol verification over real stdin/stdout
    proc = subprocess.Popen(
        [str(BIN), "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin and proc.stdout

    def send_recv(msg: dict) -> tuple[dict, float]:
        t0 = time.perf_counter()
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return json.loads(line), dt_ms

    init_r, init_ms = send_recv(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"},
        }
    )
    # Notification (no response expected)
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
    proc.stdin.flush()

    list_r, list_ms = send_recv({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    distill_r, mcp_monster_ms = send_recv(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "distill_dom",
                "arguments": {
                    "html": monster_html,
                    "budget_tokens": 1200,
                    "session_id": "stress",
                },
            },
        }
    )
    distill_payload = json.loads(distill_r["result"]["content"][0]["text"])
    # Resolve #monster-checkout or @e1 from cached session
    resolve_r, resolve_ms = send_recv(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "resolve_ref",
                "arguments": {"ref": "@e1", "session_id": "stress"},
            },
        }
    )
    resolve_payload = json.loads(resolve_r["result"]["content"][0]["text"])

    # Session-cached diff_dom (adding a modal to the 2.1 MB monster page!)
    monster_next = monster_html.replace(
        "</main>",
        '<div role="dialog" aria-label="Confirm Charge"><button id="confirm-yes">Confirm $1,420</button></div></main>',
    )
    diff_r, mcp_diff_ms = send_recv(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "diff_dom",
                "arguments": {"next_html": monster_next, "session_id": "stress"},
            },
        }
    )
    diff_payload = json.loads(diff_r["result"]["content"][0]["text"])

    audit_r, mcp_audit_ms = send_recv(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "audit_hidden", "arguments": {"html": monster_html}},
        }
    )
    audit_payload = json.loads(audit_r["result"]["content"][0]["text"])

    proc.stdin.close()
    proc.wait(timeout=5)
    stderr_out = proc.stderr.read() if proc.stderr else ""

    assert proc.returncode == 0, f"MCP exited with {proc.returncode}: {stderr_out}"
    assert "MONSTER_CANARY_" not in res_budget["output"]
    assert res_budget["stats"]["estimated_tokens"] <= 1200
    assert resolve_payload["found"] is True
    assert "Confirm $1,420" in diff_payload["output"]
    assert audit_payload["risk_level"] == "high"

    summary = {
        "monster_page": {
            "input_bytes": monster_bytes,
            "input_mb": round(monster_bytes / (1024 * 1024), 3),
            "raw_tokens": raw_tokens,
            "unbounded": {
                "output_tokens": res_unbounded["stats"]["estimated_tokens"],
                "reduction_pct": round((1 - res_unbounded["stats"]["estimated_tokens"] / raw_tokens) * 100, 2),
                "refs_count": res_unbounded["stats"]["refs_count"],
                "quarantined_hidden": res_unbounded["stats"]["quarantined_hidden"],
                "p50_ms": round(statistics.median(lat_unb), 3),
                "p95_ms": round(sorted(lat_unb)[int(0.95 * len(lat_unb))], 3),
                "max_ms": round(max(lat_unb), 3),
                "peak_rss_mb": round(rss_unbounded_mb, 2),
            },
            "budget_1200": {
                "output_tokens": res_budget["stats"]["estimated_tokens"],
                "reduction_pct": round((1 - res_budget["stats"]["estimated_tokens"] / raw_tokens) * 100, 2),
                "refs_count": res_budget["stats"]["refs_count"],
                "quarantined_hidden": res_budget["stats"]["quarantined_hidden"],
                "p50_ms": round(statistics.median(lat_1200), 3),
                "p95_ms": round(sorted(lat_1200)[int(0.95 * len(lat_1200))], 3),
                "max_ms": round(max(lat_1200), 3),
                "peak_rss_mb": round(rss_budget_mb, 2),
            },
            "audit": {
                "total_quarantined": res_audit["total_quarantined"],
                "suspicious_count": res_audit["suspicious_count"],
                "risk_level": res_audit["risk_level"],
                "latency_ms": round(res_audit["latency_ms"], 3),
                "peak_rss_mb": round(rss_audit_mb, 2),
            },
        },
        "mcp_stdio": {
            "server": init_r["result"]["serverInfo"],
            "tools": [t["name"] for t in list_r["result"]["tools"]],
            "initialize_ms": round(init_ms, 3),
            "tools_list_ms": round(list_ms, 3),
            "distill_dom_2mb_roundtrip_ms": round(mcp_monster_ms, 3),
            "distill_dom_2mb_engine_ms": round(distill_payload["latency_ms"], 3),
            "resolve_ref_roundtrip_ms": round(resolve_ms, 3),
            "resolve_ref_selector": resolve_payload["entry"]["selector"],
            "diff_dom_2mb_cached_roundtrip_ms": round(mcp_diff_ms, 3),
            "diff_dom_2mb_engine_ms": round(diff_payload["latency_ms"], 3),
            "diff_dom_tokens": diff_payload["stats"]["diff_tokens"],
            "audit_hidden_2mb_roundtrip_ms": round(mcp_audit_ms, 3),
            "audit_hidden_2mb_engine_ms": round(audit_payload["latency_ms"], 3),
            "clean_stderr": stderr_out == "",
        },
        "binary_bytes": os.path.getsize(BIN),
    }

    out_path = ROOT / "bench" / "iter4_stress_mcp_results.json"
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
