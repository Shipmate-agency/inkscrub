use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process;

use serde::{Deserialize, Serialize};

use inkscrub::{
    audit_hidden_email_html, audit_hidden_html, diff_html, distill_html, mcp, DiffStats,
    DistillMode, DistillOptions, DistillStats, HiddenFinding, RefEntry,
};

#[derive(Debug, Deserialize)]
struct BenchManifest {
    pages: Vec<BenchPage>,
}

#[derive(Debug, Deserialize)]
struct BenchPage {
    id: String,
    file: String,
}

#[derive(Debug, Serialize)]
struct BenchItemOut {
    page_id: String,
    output: String,
    refs: Vec<RefEntry>,
    stats: DistillStats,
    hidden_findings: Vec<HiddenFinding>,
    latency_ms: f64,
}

#[derive(Debug, Serialize)]
struct BenchOut {
    results: Vec<BenchItemOut>,
}

#[derive(Debug, Deserialize)]
struct DiffBenchManifest {
    pairs: Vec<DiffBenchPair>,
}

#[derive(Debug, Deserialize)]
struct DiffBenchPair {
    id: String,
    prev_file: String,
    next_file: String,
}

#[derive(Debug, Serialize)]
struct DiffBenchItemOut {
    pair_id: String,
    output: String,
    refs: Vec<RefEntry>,
    stats: DiffStats,
    hidden_findings: Vec<HiddenFinding>,
    latency_ms: f64,
}

#[derive(Debug, Serialize)]
struct DiffBenchOut {
    results: Vec<DiffBenchItemOut>,
}

fn print_usage() {
    eprintln!(
        "inkscrub {} (Inkscrub by Shipmate) — Static HTML and email distiller\n\
         \n\
         USAGE:\n\
         \tinkscrub [OPTIONS] [FILE]                   Distill HTML from FILE or stdin\n\
         \tinkscrub email [OPTIONS] [FILE]             Distill HTML email & quarantine email prompt injections\n\
         \tinkscrub diff <PREV> <NEXT> [OPTIONS]       Emit structural DOM delta between two snapshots\n\
         \tinkscrub audit [--mode email] [FILE]        Audit HTML (FILE or stdin) for hidden-CSS/comment traps (JSON)\n\
         \tinkscrub mcp                                Start built-in MCP STDIO server (distill_dom, distill_email, diff_dom, resolve_ref, audit_hidden)\n\
         \tinkscrub bench <MANIFEST> [OPTIONS]         Run single-process benchmark over manifest.json\n\
         \tinkscrub bench-diff <MANIFEST> [OPTIONS]    Run single-process trajectory diff benchmark\n\
         \n\
         OPTIONS:\n\
         \t--mode <interactive|read|form|email>        Output mode (default: interactive)\n\
         \t--budget-tokens <N>, --budget <N>           Salience-ranked exact token cap\n\
         \t--format <text|json>                        Output format (default: text)\n\
         \t--strip-hidden                              Strip hidden CSS/comment/template traps (default: ON)\n\
         \t--no-strip-hidden                           Disable hidden-CSS stripping\n\
         \t--selectors                                 Append deterministic CSS selectors inline in text output\n\
         \t-h, --help                                  Show this help message",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_budget(args: &[String], i: &mut usize) -> usize {
    *i += 1;
    let Some(val) = args.get(*i) else {
        eprintln!("error: --budget-tokens requires a positive integer value");
        process::exit(2);
    };
    val.parse::<usize>().unwrap_or_else(|_| {
        eprintln!("error: invalid --budget-tokens value '{}'", val);
        process::exit(2);
    })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }

    let mut opts = DistillOptions::default();
    let distill_args: &[String] = match args.first().map(|s| s.as_str()) {
        Some("mcp") => {
            if let Err(e) = mcp::run_stdio() {
                eprintln!("error: mcp stdio server failed: {}", e);
                process::exit(1);
            }
            return;
        }
        Some("audit") => {
            run_audit(&args[1..]);
            return;
        }
        Some("bench") => {
            run_bench(&args[1..]);
            return;
        }
        Some("bench-diff") => {
            run_bench_diff(&args[1..]);
            return;
        }
        Some("diff") => {
            run_diff(&args[1..]);
            return;
        }
        Some("email") => {
            opts.mode = DistillMode::Email;
            &args[1..]
        }
        _ => &args[..],
    };

    let mut format = "text".to_string();
    let mut file_path: Option<String> = None;

    let mut i = 0;
    while i < distill_args.len() {
        match distill_args[i].as_str() {
            "--mode" => {
                i += 1;
                let Some(val) = distill_args.get(i) else {
                    eprintln!("error: --mode requires a value");
                    process::exit(2);
                };
                match DistillMode::from_str(val) {
                    Some(m) => opts.mode = m,
                    None => {
                        eprintln!(
                            "error: unknown mode '{}' (expected interactive|read|form|email)",
                            val
                        );
                        process::exit(2);
                    }
                }
            }
            "--budget-tokens" | "--budget" => {
                opts.budget_tokens = Some(parse_budget(distill_args, &mut i));
            }
            "--format" => {
                i += 1;
                let Some(val) = distill_args.get(i) else {
                    eprintln!("error: --format requires a value");
                    process::exit(2);
                };
                if val != "text" && val != "json" {
                    eprintln!("error: unknown format '{}' (expected text|json)", val);
                    process::exit(2);
                }
                format = val.clone();
            }
            "--strip-hidden" => opts.strip_hidden = true,
            "--no-strip-hidden" => opts.strip_hidden = false,
            "--selectors" => opts.include_selectors_in_text = true,
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option '{}'", arg);
                process::exit(2);
            }
            path => {
                file_path = Some(path.to_string());
            }
        }
        i += 1;
    }

    let html = match file_path {
        Some(p) => fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("error: failed to read '{}': {}", p, e);
            process::exit(1);
        }),
        None => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf).unwrap_or_else(|e| {
                eprintln!("error: failed to read stdin: {}", e);
                process::exit(1);
            });
            buf
        }
    };

    let res = distill_html(&html, &opts);
    if format == "json" {
        let json = serde_json::to_string(&res).expect("serialize DistillResult");
        println!("{}", json);
    } else {
        println!("{}", res.output);
    }
}

fn run_audit(args: &[String]) {
    let mut file_path: Option<String> = None;
    let mut email_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --mode requires a value");
                    process::exit(2);
                };
                match DistillMode::from_str(val) {
                    Some(m) => email_mode = m == DistillMode::Email,
                    None => {
                        eprintln!(
                            "error: unknown mode '{}' (expected interactive|read|form|email)",
                            val
                        );
                        process::exit(2);
                    }
                }
            }
            "--email" => email_mode = true,
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option '{}' for audit", arg);
                process::exit(2);
            }
            path => file_path = Some(path.to_string()),
        }
        i += 1;
    }
    let html = match file_path {
        Some(p) => fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("error: failed to read '{}': {}", p, e);
            process::exit(1);
        }),
        None => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf).unwrap_or_else(|e| {
                eprintln!("error: failed to read stdin: {}", e);
                process::exit(1);
            });
            buf
        }
    };
    let report = if email_mode {
        audit_hidden_email_html(&html)
    } else {
        audit_hidden_html(&html)
    };
    println!(
        "{}",
        serde_json::to_string(&report).expect("serialize HiddenAuditReport")
    );
}

fn run_diff(args: &[String]) {
    let mut opts = DistillOptions::default();
    let mut format = "text".to_string();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --mode requires a value");
                    process::exit(2);
                };
                match DistillMode::from_str(val) {
                    Some(m) => opts.mode = m,
                    None => {
                        eprintln!(
                            "error: unknown mode '{}' (expected interactive|read|form|email)",
                            val
                        );
                        process::exit(2);
                    }
                }
            }
            "--budget-tokens" | "--budget" => {
                opts.budget_tokens = Some(parse_budget(args, &mut i));
            }
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: --format requires a value");
                    process::exit(2);
                };
                if val != "text" && val != "json" {
                    eprintln!("error: unknown format '{}' (expected text|json)", val);
                    process::exit(2);
                }
                format = val.clone();
            }
            "--strip-hidden" => opts.strip_hidden = true,
            "--no-strip-hidden" => opts.strip_hidden = false,
            "--selectors" => opts.include_selectors_in_text = true,
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option '{}'", arg);
                process::exit(2);
            }
            path => positional.push(path.to_string()),
        }
        i += 1;
    }

    if positional.len() != 2 {
        eprintln!("error: inkscrub diff requires exactly 2 files: <prev.html> <next.html>");
        process::exit(2);
    }

    let prev_html = fs::read_to_string(&positional[0]).unwrap_or_else(|e| {
        eprintln!("error: failed to read '{}': {}", positional[0], e);
        process::exit(1);
    });
    let next_html = fs::read_to_string(&positional[1]).unwrap_or_else(|e| {
        eprintln!("error: failed to read '{}': {}", positional[1], e);
        process::exit(1);
    });

    let res = diff_html(&prev_html, &next_html, &opts);
    if format == "json" {
        println!("{}", serde_json::to_string(&res).expect("serialize DiffResult"));
    } else {
        println!("{}", res.output);
    }
}

fn run_bench(args: &[String]) {
    let mut manifest_path: Option<String> = None;
    let mut opts = DistillOptions::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    if let Some(m) = DistillMode::from_str(val) {
                        opts.mode = m;
                    }
                }
            }
            "--budget-tokens" | "--budget" => {
                opts.budget_tokens = Some(parse_budget(args, &mut i));
            }
            "--strip-hidden" => opts.strip_hidden = true,
            "--no-strip-hidden" => opts.strip_hidden = false,
            "--selectors" => opts.include_selectors_in_text = true,
            arg if !arg.starts_with('-') => manifest_path = Some(arg.to_string()),
            _ => {}
        }
        i += 1;
    }

    let Some(mpath) = manifest_path else {
        eprintln!("error: inkscrub bench requires <manifest.json>");
        process::exit(2);
    };

    let raw_manifest = fs::read_to_string(&mpath).unwrap_or_else(|e| {
        eprintln!("error: failed to read manifest '{}': {}", mpath, e);
        process::exit(1);
    });
    let manifest: BenchManifest = serde_json::from_str(&raw_manifest).unwrap_or_else(|e| {
        eprintln!("error: invalid manifest JSON: {}", e);
        process::exit(1);
    });

    let base_dir = Path::new(&mpath).parent().unwrap_or_else(|| Path::new("."));

    let loaded: Vec<(String, String)> = manifest
        .pages
        .iter()
        .map(|p| {
            let fpath = base_dir.join(&p.file);
            let html = fs::read_to_string(&fpath).unwrap_or_else(|e| {
                eprintln!("error: failed to read '{}': {}", fpath.display(), e);
                process::exit(1);
            });
            (p.id.clone(), html)
        })
        .collect();

    if let Some((_, first_html)) = loaded.first() {
        let _ = distill_html(first_html, &opts);
    }

    let mut results = Vec::with_capacity(loaded.len());
    for (page_id, html) in &loaded {
        let res = distill_html(html, &opts);
        results.push(BenchItemOut {
            page_id: page_id.clone(),
            output: res.output,
            refs: res.refs,
            stats: res.stats,
            hidden_findings: res.hidden_findings,
            latency_ms: res.latency_ms,
        });
    }

    let out = BenchOut { results };
    println!(
        "{}",
        serde_json::to_string(&out).expect("serialize BenchOut")
    );
}

fn run_bench_diff(args: &[String]) {
    let mut manifest_path: Option<String> = None;
    let mut opts = DistillOptions::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    if let Some(m) = DistillMode::from_str(val) {
                        opts.mode = m;
                    }
                }
            }
            "--budget-tokens" | "--budget" => {
                opts.budget_tokens = Some(parse_budget(args, &mut i));
            }
            "--strip-hidden" => opts.strip_hidden = true,
            "--no-strip-hidden" => opts.strip_hidden = false,
            "--selectors" => opts.include_selectors_in_text = true,
            arg if !arg.starts_with('-') => manifest_path = Some(arg.to_string()),
            _ => {}
        }
        i += 1;
    }

    let Some(mpath) = manifest_path else {
        eprintln!("error: inkscrub bench-diff requires <manifest.json>");
        process::exit(2);
    };

    let raw_manifest = fs::read_to_string(&mpath).unwrap_or_else(|e| {
        eprintln!("error: failed to read manifest '{}': {}", mpath, e);
        process::exit(1);
    });
    let manifest: DiffBenchManifest = serde_json::from_str(&raw_manifest).unwrap_or_else(|e| {
        eprintln!("error: invalid diff manifest JSON: {}", e);
        process::exit(1);
    });

    let base_dir = Path::new(&mpath).parent().unwrap_or_else(|| Path::new("."));

    let loaded: Vec<(String, String, String)> = manifest
        .pairs
        .iter()
        .map(|p| {
            let prev_path = base_dir.join(&p.prev_file);
            let next_path = base_dir.join(&p.next_file);
            let prev_html = fs::read_to_string(&prev_path).unwrap_or_else(|e| {
                eprintln!("error: failed to read '{}': {}", prev_path.display(), e);
                process::exit(1);
            });
            let next_html = fs::read_to_string(&next_path).unwrap_or_else(|e| {
                eprintln!("error: failed to read '{}': {}", next_path.display(), e);
                process::exit(1);
            });
            (p.id.clone(), prev_html, next_html)
        })
        .collect();

    if let Some((_, p, n)) = loaded.first() {
        let _ = diff_html(p, n, &opts);
    }

    let mut results = Vec::with_capacity(loaded.len());
    for (pair_id, prev_html, next_html) in &loaded {
        let res = diff_html(prev_html, next_html, &opts);
        results.push(DiffBenchItemOut {
            pair_id: pair_id.clone(),
            output: res.output,
            refs: res.refs,
            stats: res.stats,
            hidden_findings: res.hidden_findings,
            latency_ms: res.latency_ms,
        });
    }

    let out = DiffBenchOut { results };
    println!(
        "{}",
        serde_json::to_string(&out).expect("serialize DiffBenchOut")
    );
}
