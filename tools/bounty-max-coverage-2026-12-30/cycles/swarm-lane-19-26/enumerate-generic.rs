// mitred bounty cycle — swarm lane 19-26 — Step 4 enumeration scanner (Rust, std-only, P3).
// Pattern-lead generation only: output is LEADS, never verdicts.
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

struct Class { name: &'static str, pats: &'static [&'static str] }
const CLASSES: &[Class] = &[
    Class { name: "shell-exec", pats: &["execSync", "execFile", "child_process", "spawn(", "subprocess", "os.system", "Popen", "exec.Command", "Command::new", "sh -c", "bash -c", "shell_exec", "passthru(", "Runtime.getRuntime().exec", "ProcessBuilder"] },
    Class { name: "deserialisation", pats: &["pickle.loads", "yaml.load(", "unserialize(", "ObjectInputStream", "readObject(", "eval(", "new Function", "vm.runIn", "marshal.loads"] },
    Class { name: "ssrf-request-construction", pats: &["fetch(", "requests.get", "requests.post", "http.Get", "http.Post", "axios", "urllib", "file_get_contents(", "curl_exec", "wp_remote_get", "wp_remote_post", "RestTemplate", "HttpClient"] },
    Class { name: "fs-path-from-input", pats: &["readFile", "writeFile", "createReadStream", "fs.open", "os.Open", "ioutil.ReadFile", "pathlib", "include(", "require(", "readfile(", "fopen("] },
    Class { name: "symlink-path-validation", pats: &["realpath", "EvalSymlinks", "resolve(", "O_NOFOLLOW", "openat", "Lstat", "symlink"] },
    Class { name: "sql-construction", pats: &["query(", "execute(", "$wpdb->query", "prepare(", "rawQuery", "createQuery", "String.format(\"SELECT", "+ \"SELECT", "sequelize.query", "knex.raw"] },
    Class { name: "xss-output-encoding", pats: &["innerHTML", "dangerouslySetInnerHTML", "document.write", "v-html", "html_safe", "raw(", "echo $_", "print $_", "insertAdjacentHTML", "DOMParser"] },
    Class { name: "authz-check", pats: &["current_user_can", "check_admin_referer", "wp_verify_nonce", "authorize", "hasPermission", "checkPermission", "verifySignature", "timingSafeEqual", "subtle.compare"] },
    Class { name: "crypto-signing", pats: &["createSign", "ecdsa", "secp256k1", "signMessage", "signTransaction", "createHmac", "md5(", "sha1(", "Math.random"] },
    Class { name: "secret-handling", pats: &["api_key", "apiKey", "private_key", "privateKey", "password", "secret", "Authorization", "console.log", "println!", "fmt.Println", "System.out.println"] },
    Class { name: "tls-verification-off", pats: &["InsecureSkipVerify", "verify=False", "rejectUnauthorized: false", "CURLOPT_SSL_VERIFYPEER", "'verify' => false", "TrustAll", "ALLOW_ALL_HOSTNAME"] },
    Class { name: "archive-extraction", pats: &["ZipInputStream", "tar.Read", "extractall", "ZipArchive", "unzip", "archive/zip", "archive/tar", "Zip Slip", "entries()"] },
];

fn esc(s: &str) -> String { s.chars().map(|c| match c { '\\' => "\\\\".to_string(), '"' => "\\\"".to_string(), c if (c as u32) < 0x20 => " ".to_string(), c => c.to_string() }).collect() }

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let rd = match fs::read_dir(dir) { Ok(r) => r, Err(_) => return };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if [".git", "node_modules", "vendor", "__pycache__", ".venv", "target"].contains(&name.as_str()) { continue; }
            walk(&p, out);
        } else { out.push(p); }
    }
}

fn main() {
    let root = std::env::args().nth(1).expect("clones dir");
    let mut repos: Vec<PathBuf> = fs::read_dir(&root).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    repos.sort();
    let mut leads: Vec<String> = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut inv: Vec<String> = Vec::new();
    let mut total_files = 0usize;
    for repo in &repos {
        let rname = repo.file_name().unwrap().to_string_lossy().to_string();
        let mut files = Vec::new(); walk(repo, &mut files);
        let mut exts: BTreeMap<String, usize> = BTreeMap::new();
        let mut per_class_stored: BTreeMap<String, usize> = BTreeMap::new();
        for f in &files {
            total_files += 1;
            let ext = f.extension().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
            *exts.entry(ext).or_default() += 1;
            let meta = match fs::metadata(f) { Ok(m) => m, Err(_) => continue };
            if meta.len() > 2_000_000 { continue; }
            let text = match fs::read_to_string(f) { Ok(t) => t, Err(_) => continue };
            let rel = f.strip_prefix(repo).unwrap().to_string_lossy().to_string();
            for (ln, line) in text.lines().enumerate() {
                for c in CLASSES {
                    if c.pats.iter().any(|p| line.contains(p)) {
                        *counts.entry(format!("{}:{}", rname, c.name)).or_default() += 1;
                        let stored = per_class_stored.entry(c.name.to_string()).or_default();
                        if *stored < 60 {
                            *stored += 1;
                            leads.push(format!("{{\"repo\":\"{}\",\"class\":\"{}\",\"file\":\"{}\",\"line\":{},\"text\":\"{}\",\"source\":\"pattern-scan-rust\"}}",
                                esc(&rname), c.name, esc(&rel), ln + 1, esc(line.trim().chars().take(200).collect::<String>().as_str())));
                        }
                    }
                }
            }
        }
        let extj = exts.iter().map(|(k, v)| format!("\"{}\":{}", esc(k), v)).collect::<Vec<_>>().join(",");
        inv.push(format!("{{\"repo\":\"{}\",\"files\":{},\"exts\":{{{}}}}}", esc(&rname), files.len(), extj));
    }
    let cj = counts.iter().map(|(k, v)| format!("\"{}\":{}", esc(k), v)).collect::<Vec<_>>().join(",");
    println!("{{\"total_files\":{},\"inventory\":[{}],\"class_counts\":{{{}}},\"leads\":[{}]}}",
        total_files, inv.join(","), cj, leads.join(","));
    eprintln!("leads_stored={}", leads.len());
}
