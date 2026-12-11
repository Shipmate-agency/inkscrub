# Inkscrub by Shipmate in brief

Inkscrub reads static HTML and produces compact input for agents. It filters hidden content using the styles in the input and keeps the links, controls, and fields an agent can act on. For HTML email, it also preserves data tables and quoted replies.

```bash
cargo build --release
./target/release/inkscrub page.html --budget 1200
./target/release/inkscrub email inbound.html
./target/release/inkscrub audit --mode email inbound.html
./target/release/inkscrub diff before.html after.html --budget 600
./target/release/inkscrub mcp
```

See the [README](README.md) for benchmark results, MCP configuration, and the Rust API.
