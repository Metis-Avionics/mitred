//! Rust pattern-lead scanner (pipeline machinery, P3). Leads are leads, never verdicts.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"") }

fn classes() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("deser_untrusted", vec!["from_slice", "from_str(", "bincode::deserialize", "postcard::from_bytes", "ciborium::from_reader", "rmp_serde", "Message::decode", "::decode(", "serde_json::from_reader"]),
        ("sig_verify", vec!["verify(", "verify_strict", "ed25519", "VerifyingKey", "Signature::from", "p256::", "ecdsa", "ring::signature", "check_signature"]),
        ("unsafe_block", vec!["unsafe {", "unsafe fn", "unsafe impl"]),
        ("update_integrity", vec!["self_update", "download_update", "firmware_update", "ota", "OTA", "update_package", "verify_update"]),
        ("secrets_handling", vec!["private_key", "secret_key", "mnemonic", "seed_phrase", "Keypair::from_bytes", "signing_key"]),
        ("unwrap_parse", vec![".parse().unwrap()", ".parse::<", "from_utf8().unwrap()", "unwrap_or_default()"]),
    ]
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() { if !p.to_string_lossy().contains("/.git") { walk(&p, out); } }
            else if p.extension().map(|x| x == "rs").unwrap_or(false) { out.push(p); }
        }
    }
}

fn main() {
    let root = std::env::args().nth(1).expect("clones root");
    let out_path = std::env::args().nth(2).expect("out path");
    let cls = classes();
    let mut repos_json = Vec::new();
    let mut total_files = 0usize;
    let mut total_leads = 0usize;
    for entry in fs::read_dir(&root).unwrap().flatten() {
        let repo = entry.path();
        if !repo.is_dir() { continue; }
        let name = entry.file_name().to_string_lossy().to_string();
        let mut files = Vec::new();
        walk(&repo, &mut files);
        files.sort();
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut file_leads: Vec<(String, Vec<String>, usize)> = Vec::new();
        for f in &files {
            let text = match fs::read_to_string(f) { Ok(t) => t, Err(_) => continue };
            let rel = f.strip_prefix(&repo).unwrap().to_string_lossy().to_string();
            let is_test = rel.contains("test") || rel.contains("/benches/");
            let mut hits: Vec<String> = Vec::new();
            let mut score = 0usize;
            for (cname, pats) in &cls {
                let mut n = 0usize;
                for line in text.lines() { for p in pats { if line.contains(p) { n += 1; } } }
                if n > 0 { *counts.entry(cname).or_default() += n; hits.push(format!("{}:{}", cname, n)); score += n; }
            }
            if !hits.is_empty() && !is_test { file_leads.push((rel, hits, score)); }
        }
        total_files += files.len();
        let repo_leads: usize = counts.values().sum();
        total_leads += repo_leads;
        file_leads.sort_by(|a, b| b.2.cmp(&a.2));
        file_leads.truncate(25);
        let counts_json: Vec<String> = counts.iter().map(|(k, v)| format!("\"{}\": {}", k, v)).collect();
        let fl_json: Vec<String> = file_leads.iter().map(|(rel, hits, s)| {
            let hj: Vec<String> = hits.iter().map(|h| format!("\"{}\"", esc(h))).collect();
            format!("{{\"file\": \"{}\", \"score\": {}, \"hits\": [{}]}}", esc(rel), s, hj.join(", "))
        }).collect();
        repos_json.push(format!("{{\"repo\": \"{}\", \"rust_files\": {}, \"lead_hits_total\": {}, \"by_class\": {{{}}}, \"top_files\": [{}]}}",
            esc(&name), files.len(), repo_leads, counts_json.join(", "), fl_json.join(", ")));
    }
    let out = format!("{{\"generated\": \"2026-12-30\", \"tool\": \"tfh-enumerate (Rust, pattern-lead scan; leads are leads)\", \"rust_files_total\": {}, \"lead_hits_total\": {}, \"repos\": [{}]}}",
        total_files, total_leads, repos_json.join(", "));
    fs::write(&out_path, out).unwrap();
    println!("rust_files={} lead_hits={}", total_files, total_leads);
}
