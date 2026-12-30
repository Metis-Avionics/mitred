//! Pattern-lead enumerator for the Airtable cycle.
//! Usage: airtable-enumerate <clones-dir> <out-json>
//! Read-only: walks source files, applies named regex-free substring
//! pattern classes, emits leads tagged by class. Leads are leads.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

struct Class {
    name: &'static str,
    needles: &'static [&'static str],
}

const CLASSES: &[Class] = &[
    Class { name: "formula-passthrough", needles: &["filterByFormula"] },
    Class { name: "api-key-handling", needles: &["apiKey", "AIRTABLE_API_KEY", "AIRTABLE_TOKEN", "authorization", "Bearer "] },
    Class { name: "url-construction", needles: &["endpointUrl", "_endpointUrl", "createSafeUrl", "new URL("] },
    Class { name: "path-interpolation-unencoded", needles: &["/${this.id}", "base._id", "this._id}"] },
    Class { name: "tls-agent-config", needles: &["rejectUnauthorized", "https.Agent", "http.Agent"] },
    Class { name: "credential-storage", needles: &["writeFileSync", "cli.json", "CONFIG_PATH", "mode: 0o600", "mode: 0o700"] },
    Class { name: "command-exec-surface", needles: &["child_process", "execSync", "spawnSync", "spawn("] },
    Class { name: "terminal-output-unsanitised", needles: &["stdout.write", "stderr.write"] },
    Class { name: "prototype-pollution-sinks", needles: &["_.merge", "_.extend", "Object.assign({},", "__proto__"] },
    Class { name: "env-access", needles: &["process.env"] },
];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if name == "node_modules" || name == ".git" { continue; }
            if p.is_dir() { walk(&p, out); } else { out.push(p); }
        }
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let clones = PathBuf::from(&args[1]);
    let out_path = &args[2];
    let mut files = Vec::new();
    walk(&clones, &mut files);
    files.sort();
    let mut total_files = 0usize;
    let mut per_repo: BTreeMap<String, usize> = BTreeMap::new();
    let mut leads: Vec<String> = Vec::new();
    let mut per_class: BTreeMap<String, usize> = BTreeMap::new();
    for f in &files {
        let ext = f.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
        if !matches!(ext.as_str(), "ts" | "js" | "mts" | "mjs" | "sh" | "json") { continue; }
        let rel = f.strip_prefix(&clones).unwrap().to_string_lossy().to_string();
        let repo = rel.split('/').next().unwrap_or("").to_string();
        total_files += 1;
        *per_repo.entry(repo.clone()).or_default() += 1;
        let text = match fs::read_to_string(f) { Ok(t) => t, Err(_) => continue };
        for (i, line) in text.lines().enumerate() {
            for c in CLASSES {
                for n in c.needles {
                    if line.contains(n) {
                        *per_class.entry(c.name.to_string()).or_default() += 1;
                        leads.push(format!(
                            "{{\"repo\":\"{}\",\"file\":\"{}\",\"line\":{},\"class\":\"{}\",\"needle\":\"{}\",\"source\":\"pattern-scan-rust\"}}",
                            esc(&repo), esc(&rel), i + 1, c.name, esc(n)
                        ));
                        break; // one lead per class per line
                    }
                }
            }
        }
    }
    let per_repo_json: Vec<String> = per_repo.iter().map(|(k, v)| format!("\"{}\":{}", esc(k), v)).collect();
    let per_class_json: Vec<String> = per_class.iter().map(|(k, v)| format!("\"{}\":{}", esc(k), v)).collect();
    let out = format!(
        "{{\n\"programme\":\"airtable\",\"scan\":\"rust pattern-lead enumerator (harness/enumerate)\",\"files_scanned\":{},\"per_repo_files\":{{{}}},\"leads_total\":{},\"leads_by_class\":{{{}}},\"leads\":[\n{}\n]}}\n",
        total_files,
        per_repo_json.join(","),
        leads.len(),
        per_class_json.join(","),
        leads.join(",\n")
    );
    fs::write(out_path, &out).unwrap();
    println!("files_scanned={} leads={} by_class={:?}", total_files, leads.len(), per_class);
}
