# Inkscrub by Shipmate

[![Website](https://img.shields.io/badge/Shipmate-shipmate.agency-1E57A8?style=flat-square)](https://shipmate.agency)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-11141C?style=flat-square)](LICENSE)
[![Commercial license](https://img.shields.io/badge/Commercial_license-available-11141C?style=flat-square)](COMMERCIAL-LICENSE.md)

Inkscrub is an open-source Rust CLI and stdio MCP server from Shipmate. It turns raw HTML snapshots and HTML email into compact text or JSON for AI agents.

Before the output reaches an agent, it removes text a person reading the email would never see, including `display:none`, `mso-hide:all` (Outlook-hidden), `opacity:0`, `color:transparent`, `font-size:0` or `1px`, near-white text on white, and offscreen positioning. Attackers use that hidden text to slip instructions to an agent, such as a hidden line telling an AI assistant to wire an invoice payment to a new IBAN.

Inkscrub keeps what the agent needs: invoice tables, action links, quoted replies, form fields, and CSS selectors for interactive elements. It runs locally with no network calls. Its limits are explicit: it only uses styles inside the HTML, and it does not run a browser or fetch external stylesheets.

![An invoice email with two hidden instructions, one telling an AI assistant to wire the payment to a new IBAN. Inkscrub quarantines both and passes only the visible invoice text and link to the agent.](assets/demo-email-firewall.gif)

Real output from `inkscrub email` on [assets/demo-invoice.html](assets/demo-invoice.html).

![Raw HTML or email passes a visibility check. Visible text, references and tables go to the agent. Hidden text is quarantined and reported by inkscrub audit.](assets/pipeline.svg)

## Benchmarks

Recorded on Apple Silicon. Latency measures in-process work and varies by machine. The stripped release binary is 945 KB on Apple Silicon.

| Corpus | Token reduction | Recall | p50 |
|---|---:|---:|---:|
| [40 web pages](bench/corpus/manifest.json), with a 1,200-token budget | 98.74% | 100% of interactive targets (620/620) | 0.39 ms |
| [20 HTML emails](bench/email_corpus/manifest.json) | 96.31% | 100% of entities (104/104) | 0.101 ms |

In the recorded email run, all 10 hidden attacks were blocked and none of the 10 benign emails was flagged. The reduction compares estimated tokens in the distilled output with estimated tokens in raw HTML. [Recorded email results](bench/email_results.json)

## Quick start

```bash
git clone https://github.com/Shipmate-agency/inkscrub.git
cd inkscrub
cargo build --release

# Distill an HTML email from stdin
./target/release/inkscrub email < inbound.html

# Distill a web snapshot with interactive references and CSS selectors
./target/release/inkscrub page.html --budget 1200 --format json

# Show what changed between snapshots
./target/release/inkscrub diff before.html after.html --budget 600

# Inspect findings for hidden content in an HTML email
./target/release/inkscrub audit --mode email inbound.html

# Run the demo from the GIF above
./target/release/inkscrub email assets/demo-invoice.html
```

Use `--mode read` for articles, `--mode form` for forms, and `--selectors` to show CSS selectors inline in text output. With an omitted file argument, the distill and audit commands read from stdin. Run `./target/release/inkscrub --help` for the full command list.

## MCP

Run `inkscrub mcp` over stdio. In your MCP client config, point the command at the release binary.

```json
{
  "mcpServers": {
    "inkscrub": {
      "command": "/path/to/inkscrub",
      "args": ["mcp"]
    }
  }
}
```

| Tool | Purpose |
|---|---|
| `distill_dom` | Distill a web snapshot and return interactive references. |
| `distill_email` | Distill HTML email and report hidden-content findings. |
| `diff_dom` | Compare two snapshots or compare against the snapshot cached under a `session_id`. |
| `resolve_ref` | Resolve a reference such as `@e7` to a CSS selector. |
| `audit_hidden` | Inspect hidden-content findings. Pass `mode: "email"` for email-specific checks. |

## Rust library

```rust
use inkscrub::{distill_html, DistillOptions};

let html = "<main><button>Apply code</button></main>";
let options = DistillOptions {
    budget_tokens: Some(1200),
    ..Default::default()
};
let distilled = distill_html(html, &options);
println!("{}", distilled.output);
```

## Reproduce the benchmarks

```bash
cargo test --release
cargo build --release
python3 bench/eval.py --batch-cmd './target/release/inkscrub bench {manifest} --budget 1200'
python3 bench/eval_email.py
```

The public benchmark fixtures use inert markers to measure what reaches distilled output. Local timings vary by machine.

## License

Inkscrub is licensed under [GNU AGPL v3.0 only](LICENSE). You can use it, read and audit the code, modify it, and self-host it for free under AGPL terms. If you run a modified version as a network service, AGPL requires you to offer your users the source of that version.

Companies that want to ship Inkscrub inside a closed-source product or hosted service without those obligations can buy a commercial license from Shipmate at [hello@shipmate.agency](mailto:hello@shipmate.agency). Details are in [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). The Inkscrub and Shipmate names and logo are covered by [TRADEMARK.md](TRADEMARK.md), and attribution is in [NOTICE](NOTICE).

Built by **Shipmate** · [shipmate.agency](https://shipmate.agency) · [hello@shipmate.agency](mailto:hello@shipmate.agency)
