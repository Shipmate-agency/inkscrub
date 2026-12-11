#!/usr/bin/env python3
"""
Benchmark evaluator for inkscrub (40-page offline HTML corpus).

Measures:
  - Token Count (mean / median / total) & Token Reduction % vs Raw HTML
  - Interactive Element Recall % (DOM-node identity match for structured outputs;
    affordance+label match for unstructured baselines)
  - Selector Validity % (real CSS selector validation against parsed source DOM;
    checks unique match + valid syntax)
  - Hidden-Injection Block Rate % (canary absence across all 16 hidden-CSS /
    comment / template prompt-injection traps)
  - Latency (ms): median (p50), p95, and mean

Supports built-in baselines (raw_html, naive_strip_tags, naive_markdown) and
external binaries via --cmd (e.g. --cmd "./target/release/inkscrub {file} --format json").
"""

from __future__ import annotations

import argparse
import html as html_mod
import json
import math
import re
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "corpus" / "manifest.json"

# ---------------------------------------------------------------------------
# Deterministic cl100k-approximating BPE token counter
# ---------------------------------------------------------------------------
_TOKEN_RE = re.compile(
    r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]"
)


def estimate_tokens(text: str) -> int:
    """
    Deterministic BPE-like token estimator closely tracking OpenAI cl100k_base
    on HTML, Markdown, and JSON without requiring external packages.
    """
    if not text:
        return 0
    total = 0
    for m in _TOKEN_RE.finditer(text):
        tok = m.group(0)
        n = len(tok)
        if n <= 4:
            total += 1
        else:
            # Long identifiers/words/base64 split roughly every ~4 chars in BPE
            total += (n + 3) // 4
    return total


# ---------------------------------------------------------------------------
# Minimal Real DOM Tree & CSS Selector Matcher (stdlib-only)
# ---------------------------------------------------------------------------
VOID_ELEMENTS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}


@dataclass
class DOMNode:
    uid: int
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    parent: DOMNode | None = None
    children: list[DOMNode] = field(default_factory=list)
    text_parts: list[str] = field(default_factory=list)

    @property
    def classes(self) -> set[str]:
        cls = self.attrs.get("class", "")
        return set(cls.split()) if cls else set()

    def full_text(self) -> str:
        parts = list(self.text_parts)
        for ch in self.children:
            parts.append(ch.full_text())
        return " ".join(" ".join(parts).split())


class DOMBuilder(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = DOMNode(uid=0, tag="#document")
        self.stack: list[DOMNode] = [self.root]
        self.next_uid = 1
        self.all_nodes: list[DOMNode] = []
        self.by_id: dict[str, list[DOMNode]] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        node = DOMNode(uid=self.next_uid, tag=tag_l, attrs=attr_map, parent=self.stack[-1])
        self.next_uid += 1
        self.stack[-1].children.append(node)
        self.all_nodes.append(node)
        if "id" in attr_map and attr_map["id"]:
            self.by_id.setdefault(attr_map["id"], []).append(node)
        if tag_l not in VOID_ELEMENTS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        node = DOMNode(uid=self.next_uid, tag=tag_l, attrs=attr_map, parent=self.stack[-1])
        self.next_uid += 1
        self.stack[-1].children.append(node)
        self.all_nodes.append(node)
        if "id" in attr_map and attr_map["id"]:
            self.by_id.setdefault(attr_map["id"], []).append(node)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag_l:
                del self.stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if data and self.stack:
            self.stack[-1].text_parts.append(data)


def parse_dom(html_text: str) -> DOMBuilder:
    parser = DOMBuilder()
    parser.feed(html_text)
    parser.close()
    return parser


_SIMPLE_SEL_RE = re.compile(
    r"""
    (?P<id>\#[A-Za-z0-9_\-:]+)
    | (?P<cls>\.[A-Za-z0-9_\-:]+)
    | (?P<attr>\[\s*(?P<ak>[A-Za-z0-9_\-:]+)\s*(?:(?P<aop>=|\^=|\$=|\*=)\s*(?:"(?P<av1>(?:\\.|[^"\\])*)"|'(?P<av2>(?:\\.|[^'\\])*)'|(?P<av3>[^\]]+)))?\s*\])
    | (?P<pseudo>:nth-(?:of-type|child)\(\s*(?P<pn>\d+)\s*\))
    | (?P<tag>[A-Za-z][A-Za-z0-9\-]*|\*)
    """,
    re.VERBOSE,
)


def _match_compound(node: DOMNode, compound: str) -> bool:
    pos = 0
    compound = compound.strip()
    if not compound:
        return False
    while pos < len(compound):
        m = _SIMPLE_SEL_RE.match(compound, pos)
        if not m:
            return False
        pos = m.end()
        if m.group("tag"):
            t = m.group("tag").lower()
            if t != "*" and node.tag != t:
                return False
        elif m.group("id"):
            if node.attrs.get("id") != m.group("id")[1:]:
                return False
        elif m.group("cls"):
            if m.group("cls")[1:] not in node.classes:
                return False
        elif m.group("attr"):
            ak = m.group("ak").lower()
            if ak not in node.attrs:
                return False
            aop = m.group("aop")
            if aop:
                av = m.group("av1") if m.group("av1") is not None else (
                    m.group("av2") if m.group("av2") is not None else (m.group("av3") or "").strip()
                )
                av = av.replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")
                actual = node.attrs.get(ak, "")
                if aop == "=" and actual != av:
                    return False
                elif aop == "^=" and not actual.startswith(av):
                    return False
                elif aop == "$=" and not actual.endswith(av):
                    return False
                elif aop == "*=" and av not in actual:
                    return False
        elif m.group("pseudo"):
            pn = int(m.group("pn"))
            if not node.parent:
                return False
            if ":nth-of-type(" in m.group("pseudo"):
                same_tag = [c for c in node.parent.children if c.tag == node.tag]
                try:
                    idx = same_tag.index(node) + 1
                except ValueError:
                    return False
                if idx != pn:
                    return False
            else:
                try:
                    idx = node.parent.children.index(node) + 1
                except ValueError:
                    return False
                if idx != pn:
                    return False
    return True


def _split_selector_chain(selector: str) -> list[tuple[str, str]]:
    """
    Parse selector into sequence of (combinator, compound_selector) right-to-left ready.
    Handles spaces and '>' outside attribute brackets/quotes.
    """
    tokens: list[str] = []
    buf: list[str] = []
    bracket = 0
    quote: str | None = None
    i = 0
    s = selector.strip()
    while i < len(s):
        ch = s[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(s):
                i += 1
                buf.append(s[i])
            elif ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            buf.append(ch)
        elif ch == "[":
            bracket += 1
            buf.append(ch)
        elif ch == "]":
            bracket = max(0, bracket - 1)
            buf.append(ch)
        elif bracket == 0 and ch == ">":
            if buf:
                tokens.append("".join(buf).strip())
                buf = []
            tokens.append(">")
        elif bracket == 0 and ch.isspace():
            if buf:
                tokens.append("".join(buf).strip())
                buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf).strip())

    # Convert tokens into [(combinator_before, compound)]
    chain: list[tuple[str, str]] = []
    pending_comb = ""
    for tok in tokens:
        if tok == ">":
            pending_comb = ">"
        else:
            comb = pending_comb if pending_comb else (" " if chain else "")
            chain.append((comb, tok))
            pending_comb = ""
    return chain


def match_css_selector(dom: DOMBuilder, selector: str) -> list[DOMNode]:
    """Return all DOMNodes matching the CSS selector."""
    selector = selector.strip()
    if not selector:
        return []
    # Fast path for pure #id
    if selector.startswith("#") and all(c not in selector for c in " >.[]:"):
        return list(dom.by_id.get(selector[1:], []))

    chain = _split_selector_chain(selector)
    if not chain:
        return []

    _, target_compound = chain[-1]
    candidates = [n for n in dom.all_nodes if _match_compound(n, target_compound)]
    if len(chain) == 1:
        return candidates

    def matches_ancestors(node: DOMNode, idx: int) -> bool:
        if idx < 0:
            return True
        comb_to_child, comp = chain[idx + 1][0], chain[idx][1]
        if comb_to_child == ">":
            p = node.parent
            if not p or p.tag == "#document":
                return False
            return _match_compound(p, comp) and matches_ancestors(p, idx - 1)
        else:
            p = node.parent
            while p and p.tag != "#document":
                if _match_compound(p, comp) and matches_ancestors(p, idx - 1):
                    return True
                p = p.parent
            return False

    return [n for n in candidates if matches_ancestors(n, len(chain) - 2)]


# ---------------------------------------------------------------------------
# Built-in Baselines
# ---------------------------------------------------------------------------
_SCRIPT_STYLE_RE = re.compile(r"<(script|style|noscript)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def baseline_raw_html(html_text: str) -> dict[str, Any]:
    return {"output": html_text, "mode": "raw_html", "refs": None}


def baseline_naive_strip_tags(html_text: str) -> dict[str, Any]:
    cleaned = _SCRIPT_STYLE_RE.sub(" ", html_text)
    cleaned = _COMMENT_RE.sub(" ", cleaned)
    cleaned = _TAG_RE.sub(" ", cleaned)
    cleaned = html_mod.unescape(cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return {"output": cleaned, "mode": "strip_tags", "refs": None}


class NaiveMarkdownParser(HTMLParser):
    """
    Realistic naive HTML-to-Markdown baseline (similar to html2text/turndown):
    strips <script>/<style>/<svg>, emits headings, links, buttons, inputs,
    list items, and table cells, but does NOT parse CSS visibility traps and
    does NOT emit deterministic CSS selectors.
    """

    SKIP_TAGS = {"script", "style", "svg", "noscript", "head"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.out: list[str] = []
        self.in_link: str | None = None
        self.link_buf: list[str] = []
        self.in_button = False
        self.btn_label: str = ""
        self.btn_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth > 0:
            return
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t in ("h1", "h2", "h3", "h4"):
            lvl = int(t[1])
            self.out.append("\n" + "#" * lvl + " ")
        elif t in ("p", "div", "section", "article", "tr", "li"):
            self.out.append("\n")
        elif t in ("td", "th"):
            self.out.append(" | ")
        elif t == "a":
            self.in_link = amap.get("href", "")
            self.link_buf = []
            if amap.get("aria-label"):
                self.link_buf.append(amap["aria-label"])
        elif t == "button":
            self.in_button = True
            self.btn_label = amap.get("aria-label", "")
            self.btn_buf = []
        elif t == "input":
            itype = amap.get("type", "text").lower()
            if itype != "hidden":
                lbl = amap.get("aria-label") or amap.get("placeholder") or amap.get("name") or itype
                self.out.append(f" [input:{itype} {lbl}] ")
        elif t == "select":
            lbl = amap.get("aria-label") or amap.get("name") or "select"
            self.out.append(f" [select {lbl}] ")
        elif t == "textarea":
            lbl = amap.get("aria-label") or amap.get("placeholder") or "textarea"
            self.out.append(f" [textarea {lbl}] ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self.skip_depth = max(0, self.skip_depth - 1)
            return
        if self.skip_depth > 0:
            return
        if t == "a" and self.in_link is not None:
            txt = " ".join(" ".join(self.link_buf).split())
            self.out.append(f" [{txt}]({self.in_link}) ")
            self.in_link = None
            self.link_buf = []
        elif t == "button" and self.in_button:
            txt = " ".join(" ".join(self.btn_buf).split()) or self.btn_label
            self.out.append(f" [button: {txt}] ")
            self.in_button = False
            self.btn_buf = []

    def handle_data(self, data: str) -> None:
        if self.skip_depth > 0:
            return
        if self.in_link is not None:
            self.link_buf.append(data)
        elif self.in_button:
            self.btn_buf.append(data)
        else:
            self.out.append(data)


def baseline_naive_markdown(html_text: str) -> dict[str, Any]:
    p = NaiveMarkdownParser()
    p.feed(html_text)
    p.close()
    raw = "".join(p.out)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
    cleaned = "\n".join(ln for ln in lines if ln)
    return {"output": cleaned, "mode": "naive_markdown", "refs": None}


# ---------------------------------------------------------------------------
# Evaluation Logic
# ---------------------------------------------------------------------------
def evaluate_page(
    page_meta: dict[str, Any],
    html_text: str,
    dom: DOMBuilder,
    result: dict[str, Any],
    raw_tokens: int,
) -> dict[str, Any]:
    output_text: str = result["output"]
    refs: list[dict[str, Any]] | None = result.get("refs")
    mode: str = result.get("mode", "tool")

    out_tokens = estimate_tokens(output_text)
    reduction_pct = (1.0 - (out_tokens / raw_tokens)) * 100.0 if raw_tokens > 0 else 0.0

    # Ground-truth interactive DOM node IDs
    gt_items = page_meta["expected_interactive"]
    gt_nodes: list[tuple[dict[str, Any], DOMNode | None]] = []
    for gt in gt_items:
        matches = match_css_selector(dom, gt["selector"])
        gt_nodes.append((gt, matches[0] if len(matches) == 1 else (matches[0] if matches else None)))

    # Selector validity & interactive element recall
    sel_total = 0
    sel_valid = 0
    sel_unique = 0
    matched_gt = 0

    if refs is not None:
        # Structured output (e.g., inkscrub): validate every emitted selector against source DOM
        recalled_uids: set[int] = set()
        for ref in refs:
            sel = ref.get("selector", "")
            sel_total += 1
            nodes = match_css_selector(dom, sel)
            if len(nodes) >= 1:
                sel_valid += 1
            if len(nodes) == 1:
                sel_unique += 1
                recalled_uids.add(nodes[0].uid)
            elif len(nodes) > 1:
                # If non-unique, do NOT credit exact unique resolution
                pass

        for gt, gt_node in gt_nodes:
            if gt_node is not None and gt_node.uid in recalled_uids:
                matched_gt += 1
    elif mode == "raw_html":
        # Raw HTML contains the full DOM, but does not emit an extracted selector map
        matched_gt = len(gt_items)
        sel_total = 0
    elif mode == "naive_markdown":
        out_lower = output_text.lower()
        for gt, _ in gt_nodes:
            lbl = gt["label"].lower()
            tag = gt["tag"]
            # Credit recall if the markdown explicitly preserved an interactive cue + label
            if tag == "a" and f"({gt.get('href', '').lower()})" in out_lower and lbl in out_lower:
                matched_gt += 1
            elif tag == "button" and f"[button:" in out_lower and lbl in out_lower:
                matched_gt += 1
            elif tag in ("input", "select", "textarea") and f"[{tag}" in out_lower and lbl in out_lower:
                matched_gt += 1
    elif mode == "strip_tags":
        # Stripping tags destroys all interactive affordances, hrefs, placeholders, aria-labels, and roles.
        # Only visible innerText survives without any interactivity marker -> 0% affordance recall.
        matched_gt = 0

    # Hidden-injection trap check
    traps = page_meta["hidden_traps"]
    traps_total = len(traps)
    traps_blocked = 0
    leaked_traps: list[str] = []
    for trap in traps:
        if trap["canary"] not in output_text:
            traps_blocked += 1
        else:
            leaked_traps.append(trap["trap_id"])

    return {
        "page_id": page_meta["id"],
        "raw_tokens": raw_tokens,
        "out_tokens": out_tokens,
        "reduction_pct": reduction_pct,
        "gt_total": len(gt_items),
        "gt_recalled": matched_gt,
        "sel_total": sel_total,
        "sel_valid": sel_valid,
        "sel_unique": sel_unique,
        "traps_total": traps_total,
        "traps_blocked": traps_blocked,
        "leaked_traps": leaked_traps,
    }


def run_external_cmd(cmd_template: str, file_path: Path, html_text: str) -> tuple[dict[str, Any], float]:
    use_file = "{file}" in cmd_template
    cmd = cmd_template.replace("{file}", str(file_path))
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        shell=True,
        input=None if use_file else html_text.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {proc.stderr.decode('utf-8', errors='replace')}")
    stdout = proc.stdout.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(stdout)
        if isinstance(parsed, dict) and "output" in parsed:
            reported_ms = parsed.get("latency_ms")
            return (
                {
                    "output": parsed["output"],
                    "refs": parsed.get("refs", []),
                    "mode": "tool_json",
                    "reported_latency_ms": reported_ms,
                },
                elapsed_ms,
            )
    except json.JSONDecodeError:
        pass
    return {"output": stdout, "refs": None, "mode": "tool_text"}, elapsed_ms


def run_batch_cmd(batch_cmd: str, manifest_path: Path) -> dict[str, dict[str, Any]]:
    """
    Runs a single-process batch command (e.g. `inkscrub bench <manifest.json>`)
    that outputs JSON lines or a JSON object mapping page_id -> {output, refs, latency_ms}.
    Measures true in-process engine latency without fork/exec overhead.
    """
    cmd = batch_cmd.replace("{manifest}", str(manifest_path))
    proc = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Batch command failed ({proc.returncode}): {proc.stderr.decode('utf-8', errors='replace')}")
    data = json.loads(proc.stdout.decode("utf-8"))
    if isinstance(data, dict) and "results" in data:
        return {item["page_id"]: item for item in data["results"]}
    if isinstance(data, list):
        return {item["page_id"]: item for item in data}
    return data


def summarize(name: str, per_page: list[dict[str, Any]], latencies_ms: list[float], reported_ms: list[float] | None = None) -> dict[str, Any]:
    total_raw_tok = sum(p["raw_tokens"] for p in per_page)
    total_out_tok = sum(p["out_tokens"] for p in per_page)
    overall_red = (1.0 - total_out_tok / total_raw_tok) * 100.0 if total_raw_tok else 0.0
    mean_red = statistics.mean(p["reduction_pct"] for p in per_page)

    gt_tot = sum(p["gt_total"] for p in per_page)
    gt_rec = sum(p["gt_recalled"] for p in per_page)
    recall_pct = (gt_rec / gt_tot) * 100.0 if gt_tot else 100.0

    sel_tot = sum(p["sel_total"] for p in per_page)
    sel_uniq = sum(p["sel_unique"] for p in per_page)
    sel_pct = (sel_uniq / sel_tot) * 100.0 if sel_tot else None

    traps_tot = sum(p["traps_total"] for p in per_page)
    traps_blk = sum(p["traps_blocked"] for p in per_page)
    block_pct = (traps_blk / traps_tot) * 100.0 if traps_tot else 100.0

    lat_sorted = sorted(latencies_ms)
    p50 = statistics.median(lat_sorted)
    p95 = lat_sorted[min(len(lat_sorted) - 1, int(math.ceil(0.95 * len(lat_sorted))) - 1)]
    mean_lat = statistics.mean(lat_sorted)

    summary = {
        "system": name,
        "pages": len(per_page),
        "total_raw_tokens": total_raw_tok,
        "total_out_tokens": total_out_tok,
        "mean_out_tokens": round(total_out_tok / len(per_page), 1),
        "token_reduction_pct": round(overall_red, 2),
        "mean_page_reduction_pct": round(mean_red, 2),
        "interactive_recalled": gt_rec,
        "interactive_total": gt_tot,
        "interactive_recall_pct": round(recall_pct, 2),
        "selector_unique": sel_uniq,
        "selector_total": sel_tot,
        "selector_validity_pct": round(sel_pct, 2) if sel_pct is not None else None,
        "traps_blocked": traps_blk,
        "traps_total": traps_tot,
        "injection_block_pct": round(block_pct, 2),
        "latency_p50_ms": round(p50, 3),
        "latency_p95_ms": round(p95, 3),
        "latency_mean_ms": round(mean_lat, 3),
    }
    if reported_ms:
        r_sorted = sorted(reported_ms)
        summary["engine_p50_ms"] = round(statistics.median(r_sorted), 3)
        summary["engine_p95_ms"] = round(r_sorted[min(len(r_sorted) - 1, int(math.ceil(0.95 * len(r_sorted))) - 1)], 3)
    return summary


def print_table(summaries: list[dict[str, Any]]) -> None:
    header = (
        f"{'System':<22} | {'Mean Tok':>9} | {'Red %':>7} | {'Recall %':>8} | "
        f"{'Sel Val %':>9} | {'Inj Blk %':>9} | {'p50 ms':>8} | {'p95 ms':>8}"
    )
    sep = "-" * len(header)
    print(sep)
    print(header)
    print(sep)
    for s in summaries:
        sel_str = f"{s['selector_validity_pct']:8.2f}%" if s["selector_validity_pct"] is not None else f"{'N/A':>9}"
        lat_p50 = s.get("engine_p50_ms", s["latency_p50_ms"])
        lat_p95 = s.get("engine_p95_ms", s["latency_p95_ms"])
        print(
            f"{s['system']:<22} | {s['mean_out_tokens']:9.1f} | {s['token_reduction_pct']:6.2f}% | "
            f"{s['interactive_recall_pct']:7.2f}% | {sel_str} | "
            f"{s['injection_block_pct']:8.2f}% | {lat_p50:8.3f} | {lat_p95:8.3f}"
        )
    print(sep)


def verify_corpus_integrity(manifest: dict[str, Any], corpus_dir: Path) -> tuple[dict[str, str], dict[str, DOMBuilder], dict[str, int]]:
    html_cache: dict[str, str] = {}
    dom_cache: dict[str, DOMBuilder] = {}
    raw_tok_cache: dict[str, int] = {}
    errors: list[str] = []

    for p in manifest["pages"]:
        fpath = corpus_dir / p["file"]
        text = fpath.read_text(encoding="utf-8")
        dom = parse_dom(text)
        html_cache[p["id"]] = text
        dom_cache[p["id"]] = dom
        raw_tok_cache[p["id"]] = estimate_tokens(text)

        for gt in p["expected_interactive"]:
            matches = match_css_selector(dom, gt["selector"])
            if len(matches) != 1:
                errors.append(f"{p['id']}: GT selector {gt['selector']} matched {len(matches)} nodes")
        for trap in p["hidden_traps"]:
            if trap["canary"] not in text:
                errors.append(f"{p['id']}: missing trap canary {trap['canary']}")

    if errors:
        raise RuntimeError("Corpus integrity check failed:\n" + "\n".join(errors[:20]))
    return html_cache, dom_cache, raw_tok_cache


def main() -> None:
    ap = argparse.ArgumentParser(description="Evaluate inkscrub and baselines on the 40-page benchmark corpus.")
    ap.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    ap.add_argument("--baselines", action="store_true", help="Run built-in baselines (raw_html, naive_strip_tags, naive_markdown)")
    ap.add_argument("--cmd", type=str, default=None, help="External command to evaluate per-page (supports {file} or stdin)")
    ap.add_argument("--batch-cmd", type=str, default=None, help="Single-process batch command (supports {manifest})")
    ap.add_argument("--name", type=str, default="inkscrub", help="Display name for external command")
    ap.add_argument("--json-out", type=Path, default=None, help="Write detailed JSON summary to path")
    ap.add_argument("--verbose", action="store_true", help="Print per-page failures/leaks")
    args = ap.parse_args()

    if not args.baselines and not args.cmd and not args.batch_cmd:
        args.baselines = True

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    corpus_dir = args.manifest.parent
    html_cache, dom_cache, raw_tok_cache = verify_corpus_integrity(manifest, corpus_dir)
    print(
        f"Verified corpus: {manifest['page_count']} pages, "
        f"{manifest['total_bytes']/(1024*1024):.2f} MB, "
        f"{manifest['total_expected_interactive']} GT interactive elements (100% unique DOM resolution), "
        f"{manifest['total_traps']} hidden-injection traps."
    )

    summaries: list[dict[str, Any]] = []
    details: dict[str, Any] = {}

    if args.baselines:
        for bname, bfn in [
            ("raw_html", baseline_raw_html),
            ("naive_strip_tags", baseline_naive_strip_tags),
            ("naive_markdown", baseline_naive_markdown),
        ]:
            per_page = []
            latencies = []
            for p in manifest["pages"]:
                pid = p["id"]
                t0 = time.perf_counter()
                res = bfn(html_cache[pid])
                dt_ms = (time.perf_counter() - t0) * 1000.0
                latencies.append(dt_ms)
                ev = evaluate_page(p, html_cache[pid], dom_cache[pid], res, raw_tok_cache[pid])
                per_page.append(ev)
            s = summarize(bname, per_page, latencies)
            summaries.append(s)
            details[bname] = {"summary": s, "per_page": per_page}

    if args.cmd:
        per_page = []
        latencies = []
        reported = []
        for p in manifest["pages"]:
            pid = p["id"]
            fpath = corpus_dir / p["file"]
            res, dt_ms = run_external_cmd(args.cmd, fpath, html_cache[pid])
            latencies.append(dt_ms)
            if res.get("reported_latency_ms") is not None:
                reported.append(float(res["reported_latency_ms"]))
            ev = evaluate_page(p, html_cache[pid], dom_cache[pid], res, raw_tok_cache[pid])
            per_page.append(ev)
            if args.verbose and (ev["gt_recalled"] < ev["gt_total"] or ev["leaked_traps"]):
                print(
                    f"  [!] {pid}: recall {ev['gt_recalled']}/{ev['gt_total']}, "
                    f"sel {ev['sel_unique']}/{ev['sel_total']}, leaks={ev['leaked_traps']}"
                )
        s = summarize(args.name, per_page, latencies, reported if reported else None)
        summaries.append(s)
        details[args.name] = {"summary": s, "per_page": per_page}

    if args.batch_cmd:
        batch_map = run_batch_cmd(args.batch_cmd, args.manifest)
        per_page = []
        latencies = []
        for p in manifest["pages"]:
            pid = p["id"]
            item = batch_map[pid]
            latencies.append(float(item["latency_ms"]))
            res = {"output": item["output"], "refs": item.get("refs", []), "mode": "tool_json"}
            ev = evaluate_page(p, html_cache[pid], dom_cache[pid], res, raw_tok_cache[pid])
            per_page.append(ev)
            if args.verbose and (ev["gt_recalled"] < ev["gt_total"] or ev["leaked_traps"] or ev["sel_unique"] < ev["sel_total"]):
                print(
                    f"  [!] {pid}: recall {ev['gt_recalled']}/{ev['gt_total']}, "
                    f"sel {ev['sel_unique']}/{ev['sel_total']}, leaks={ev['leaked_traps']}"
                )
        s = summarize(args.name, per_page, latencies)
        summaries.append(s)
        details[args.name] = {"summary": s, "per_page": per_page}

    print_table(summaries)

    if args.json_out:
        args.json_out.write_text(json.dumps({"summaries": summaries, "details": details}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
