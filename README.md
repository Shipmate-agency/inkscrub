<p align="center"><img src="assets/social-preview.png" alt="Shipmate Inkscrub banner: 10 plugged, meaning 10 of 10 hidden email attacks blocked. HTML and email firewall, 0.101 ms, 96.3% fewer tokens." width="100%"></p>

<p align="center"><b>10 plugged means 10 of 10 hidden email attacks blocked.</b></p>

<p align="center">
<a href="https://shipmate.agency/tools/inkscrub"><img src="https://img.shields.io/badge/Shipmate-shipmate.agency-1E57A8?style=flat-square" alt="Shipmate"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0--only-11141C?style=flat-square" alt="License: AGPL-3.0-only"></a>
<a href="COMMERCIAL-LICENSE.md"><img src="https://img.shields.io/badge/Commercial_license-available-11141C?style=flat-square" alt="Commercial license available"></a>
</p>

# Inkscrub by Shipmate

Hidden text can steer AI agents. Inkscrub strips it from HTML email and web pages before your agent reads them, and keeps the tables, links and forms.

- Removes hidden text readers never see; 0.101 ms p50 per email.
- Keeps invoice tables, links, replies, fields, selectors; 96% fewer tokens.
- One 945 KB Rust binary; local CLI and MCP; no network calls.

![An invoice email with two hidden instructions, one telling an AI assistant to wire the payment to a new IBAN. Inkscrub quarantines both and passes only the visible invoice text and link to the agent.](assets/demo-email-firewall.gif)

## Quick start

```bash
git clone https://github.com/Shipmate-agency/inkscrub.git && cd inkscrub
cargo build --release
./target/release/inkscrub email assets/demo-invoice.html
```

That last command prints the demo above.

**More:** [shipmate.agency/tools/inkscrub](https://shipmate.agency/tools/inkscrub) · Companion tool: [Sorka](https://github.com/Shipmate-agency/sorka) limits what an agent can do with what it read.

---

## For engineers

### Benchmarks

Recorded on Apple Silicon. Latency is in-process and varies by machine.

| Corpus | Token reduction | Recall | p50 |
|---|---:|---:|---:|
| [40 web pages](bench/corpus/manifest.json), 1,200-token budget | 98.74% | 620/620 interactive targets | 0.39 ms |
| [20 HTML emails](bench/email_corpus/manifest.json) | 96.31% | 104/104 entities | 0.101 ms |
| Hidden attacks in the email run | | 10/10 blocked, 0/10 benign flagged | |

Token reduction compares estimated tokens in the output with raw HTML. [Recorded email results](bench/email_results.json)

### How it works

![Raw HTML or email passes a visibility check. Visible text, references and tables go to the agent. Hidden text is quarantined and reported by inkscrub audit.](assets/pipeline.svg)

Each node passes a visibility check built from inline styles and `<style>` blocks. Hidden when it uses:

`display:none` · `visibility:hidden` · `mso-hide:all` · `opacity:0` · `color:transparent` · `font-size:0` or `1px` · `clip-path` · near-white text on white · offscreen positioning

Visible text, tables and interactive references go to the agent. Hidden text is quarantined and reported by `inkscrub audit`.

### Commands

| Command | What it does |
|---|---|
| `inkscrub email < inbound.html` | Distill an HTML email |
| `inkscrub page.html --budget 1200 --format json` | Distill a web snapshot with refs and CSS selectors |
| `inkscrub diff before.html after.html --budget 600` | Show what changed between snapshots |
| `inkscrub audit --mode email inbound.html` | List hidden-content findings |

Modes: `--mode read` for articles, `--mode form` for forms. `--selectors` shows CSS selectors inline. With no file argument, distill and audit read stdin. `inkscrub --help` lists everything.

### MCP

```json
{
  "mcpServers": {
    "inkscrub": { "command": "/path/to/inkscrub", "args": ["mcp"] }
  }
}
```

| Tool | Purpose |
|---|---|
| `distill_dom` | Distill a web snapshot and return interactive references |
| `distill_email` | Distill HTML email and report hidden-content findings |
| `diff_dom` | Compare two snapshots, or against one cached under a `session_id` |
| `resolve_ref` | Resolve a reference such as `@e7` to a CSS selector |
| `audit_hidden` | Hidden-content findings; pass `mode: "email"` for email checks |

### Rust library

```rust
use inkscrub::{distill_html, DistillOptions};

let options = DistillOptions { budget_tokens: Some(1200), ..Default::default() };
let distilled = distill_html("<main><button>Apply code</button></main>", &options);
println!("{}", distilled.output);
```

### Reproduce

```bash
cargo test --release && cargo build --release
python3 bench/eval.py --batch-cmd './target/release/inkscrub bench {manifest} --budget 1200'
python3 bench/eval_email.py
```

Public fixtures use inert markers to measure what reaches the output.

### Scope limits

- Reads only styles inside the HTML. It does not fetch external stylesheets.
- Does not run a browser or JavaScript, so script-driven hiding is out of scope.
- Removes hidden text. It does not judge whether visible text is malicious.

### License

[AGPL-3.0-only](LICENSE): free to use, audit, modify and self-host. If you run a modified version as a network service, AGPL requires you to offer its source to your users.

To ship Inkscrub in a closed-source product or hosted service without those terms, buy a commercial license: [hello@shipmate.agency](mailto:hello@shipmate.agency) · [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). Names and logo: [TRADEMARK.md](TRADEMARK.md). Attribution: [NOTICE](NOTICE).

Built by **Shipmate** · [shipmate.agency](https://shipmate.agency) · [hello@shipmate.agency](mailto:hello@shipmate.agency)
