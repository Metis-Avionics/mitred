//! CLI for the corpus v8.1 tooling port.
//!   corpus-tools-rs build-v81 <v8.jsonl> <v81.jsonl> [stats.json]
//!   corpus-tools-rs validate <corpus.jsonl> <report.json>
//! Mirrors the Python originals' stdout (stats / report printed pretty,
//! indent=1) and file outputs (build: one sorted-keys dumps per line;
//! validate: pretty report with no trailing newline).

use corpus_tools_rs::{
    build_stats_json, build_v81, parse_jsonl, py_dumps_pretty1, py_dumps_sorted, sha256_hex,
    validate,
};
use std::process::ExitCode;

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("build-v81") if args.len() >= 3 => {
            let src = &args[1];
            let dst = &args[2];
            let src_bytes = std::fs::read(src).map_err(|e| format!("read {src}: {e}"))?;
            let v8_sha = sha256_hex(&src_bytes);
            let text = String::from_utf8(src_bytes).map_err(|e| format!("utf8: {e}"))?;
            let rows = parse_jsonl(&text)?;
            let (out, counts) = build_v81(&rows);
            let mut buf = String::new();
            for r in &out {
                buf.push_str(&py_dumps_sorted(r));
                buf.push('\n');
            }
            std::fs::write(dst, &buf).map_err(|e| format!("write {dst}: {e}"))?;
            let v81_sha = sha256_hex(buf.as_bytes());
            let stats = build_stats_json(out.len(), &counts, &v81_sha, &v8_sha);
            let pretty = py_dumps_pretty1(&stats);
            if let Some(stats_path) = args.get(3) {
                std::fs::write(stats_path, &pretty)
                    .map_err(|e| format!("write {stats_path}: {e}"))?;
            }
            println!("{pretty}");
            Ok(())
        }
        Some("validate") if args.len() >= 3 => {
            let src = &args[1];
            let out_path = &args[2];
            let text = std::fs::read_to_string(src).map_err(|e| format!("read {src}: {e}"))?;
            let rows = parse_jsonl(&text)?;
            let report = validate(&rows, src);
            let pretty = py_dumps_pretty1(&report);
            std::fs::write(out_path, &pretty)
                .map_err(|e| format!("write {out_path}: {e}"))?;
            println!("{pretty}");
            Ok(())
        }
        _ => Err(
            "usage: corpus-tools-rs build-v81 <v8.jsonl> <v81.jsonl> [stats.json] | validate <corpus.jsonl> <report.json>"
                .to_string(),
        ),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
