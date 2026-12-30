// mitred bounty cycle — swarm lane 43-56 — enumeration scanner (Rust, std-only, P3).
// Pattern-lead generation only: output is LEADS, never verdicts.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
struct Class { name: &'static str, pats: &'static [&'static str] }
const CLASSES: &[Class] = &[
    Class { name: "command-exec", pats: &["system(", "popen(", "execSync", "child_process", "ProcessBuilder", "Runtime.exec", "shell_exec", "passthru(", "Open3.", "Command::new", "os.system", "subprocess"] },
    Class { name: "sql-construction", pats: &["find_by_sql", "SELECT ", "INSERT INTO", "mysql_query", "$wpdb->query"] },
    Class { name: "deserialisation", pats: &["unserialize(", "Marshal.load", "YAML.load", "ObjectInputStream", "readObject", "pickle.loads", "XMLDecoder"] },
    Class { name: "ssrf-http-client", pats: &["curl_exec", "file_get_contents(", "Net::HTTP", "Faraday", "HTTParty", "URI.open", "requests.get", "HttpClient"] },
    Class { name: "path-traversal-fs", pats: &["move_uploaded_file", "send_file", "realpath"] },
    Class { name: "crypto-weak", pats: &["md5(", "sha1(", "ECB", "Math.random", "VERIFY_NONE", "rejectUnauthorized: false", "InsecureSkipVerify", "verify => false"] },
    Class { name: "auth-session", pats: &["$_SESSION", "setcookie", "password_hash", "bcrypt"] },
    Class { name: "xss-output", pats: &["innerHTML", "document.write", "html_safe", "dangerouslySetInnerHTML", "v-html"] },
    Class { name: "upload-handling", pats: &["$_FILES", "move_uploaded_file", "multipart"] },
    Class { name: "memory-unsafe-c", pats: &["strcpy", "strcat", "gets(", "alloca"] },
    Class { name: "eval-dynamic", pats: &["eval(", "instance_eval", "class_eval", "send(", "__call", "call_user_func"] },
    Class { name: "secret-handling", pats: &["AWS_SECRET", "private_key", "api_key", "apiKey"] },
];
fn esc(s: &str) -> String { s.chars().map(|c| match c { '\\' => "\\\\".to_string(), '"' => "\\\"".to_string(), c if (c as u32) < 0x20 => " ".to_string(), c => c.to_string() }).collect() }
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let rd = match fs::read_dir(dir) { Ok(r) => r, Err(_) => return };
    for e in rd.flatten() { let p = e.path(); let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() { if [".git","node_modules","vendor","__pycache__",".venv","target","bower_components"].contains(&name.as_str()) { continue; } walk(&p, out); } else { out.push(p); } }
}
fn main() {
    let root = std::env::args().nth(1).expect("clones dir");
    let mut repos: Vec<PathBuf> = fs::read_dir(&root).map(|r| r.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default();
    repos.sort();
    let mut leads: Vec<String> = Vec::new(); let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut inv: Vec<String> = Vec::new(); let mut total_files = 0usize;
    for repo in &repos {
        let rname = repo.file_name().unwrap().to_string_lossy().to_string();
        let mut files = Vec::new(); walk(repo, &mut files);
        let mut exts: BTreeMap<String, usize> = BTreeMap::new(); let mut per: BTreeMap<String, usize> = BTreeMap::new();
        for f in &files { total_files += 1;
            let ext = f.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default(); *exts.entry(ext).or_default() += 1;
            let meta = match fs::metadata(f) { Ok(m) => m, Err(_) => continue }; if meta.len() > 2_000_000 { continue; }
            let text = match fs::read_to_string(f) { Ok(t) => t, Err(_) => continue };
            let rel = f.strip_prefix(repo).unwrap().to_string_lossy().to_string();
            for (ln, line) in text.lines().enumerate() { for c in CLASSES { if c.pats.iter().any(|p| line.contains(p)) {
                *counts.entry(format!("{}:{}", rname, c.name)).or_default() += 1;
                let s = per.entry(c.name.to_string()).or_default(); if *s < 40 { *s += 1;
                    leads.push(format!("{{\"repo\":\"{}\",\"class\":\"{}\",\"file\":\"{}\",\"line\":{},\"text\":\"{}\",\"source\":\"pattern-scan-rust\"}}", esc(&rname), c.name, esc(&rel), ln+1, esc(line.trim().chars().take(200).collect::<String>().as_str()))); }
            } } }
        }
        let extj = exts.iter().map(|(k,v)| format!("\"{}\":{}", esc(k), v)).collect::<Vec<_>>().join(",");
        inv.push(format!("{{\"repo\":\"{}\",\"files\":{},\"exts\":{{{}}}}}", esc(&rname), files.len(), extj));
    }
    let cj = counts.iter().map(|(k,v)| format!("\"{}\":{}", esc(k), v)).collect::<Vec<_>>().join(",");
    println!("{{\"total_files\":{},\"inventory\":[{}],\"class_counts\":{{{}}},\"leads\":[{}]}}", total_files, inv.join(","), cj, leads.join(","));
    eprintln!("leads_stored={}", leads.len());
}
