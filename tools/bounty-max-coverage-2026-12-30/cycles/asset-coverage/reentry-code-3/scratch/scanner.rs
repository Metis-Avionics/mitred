// mitred reentry-code-3 enumeration scanner (Rust, P3 pipeline machinery)
// Pattern-lead scan only: hits are leads (bronze), never verdicts.
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn classes() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("php_unauth_ajax", vec!["wp_ajax_nopriv_"]),
        ("php_user_input", vec!["$_GET", "$_POST", "$_REQUEST", "$_FILES", "$_COOKIE"]),
        ("php_nonce_check", vec!["check_ajax_referer", "check_admin_referer", "wp_verify_nonce"]),
        ("php_capability_check", vec!["current_user_can"]),
        ("php_dangerous_sink", vec!["unserialize(", "eval(", "create_function"] ),
        ("php_sql_concat", vec!["$wpdb->query(", "$wpdb->get_results("]),
        ("java_xxe_surface", vec!["DocumentBuilderFactory", "SAXParserFactory", "XMLReaderFactory", "SAXReader", "Unmarshaller"] ),
        ("java_deserialization", vec!["readObject(", "ObjectInputStream", "XMLDecoder"] ),
        ("java_exec", vec!["Runtime.getRuntime().exec", "ProcessBuilder"] ),
        ("java_weak_crypto", vec!["MessageDigest.getInstance(\"MD5", "MessageDigest.getInstance(\"SHA1", "DESede", "ECB/"] ),
        ("auth_annotation", vec!["@Secured", "@PreAuthorize", "requiresAuthentication"] ),
        ("shell_injection_surface", vec!["sh -c", "/bin/sh", "bash -c"] ),
        ("yaml_unsafe_load", vec!["Yaml().load(", "new Yaml()", "loadAs("] ),
    ]
}

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if name == ".git" || name == "target" || name == "node_modules" { continue; }
            if p.is_dir() { walk(&p, out); } else { out.push(p); }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = Path::new(&args[1]);
    let mut files = Vec::new();
    walk(root, &mut files);
    let mut hits: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    for f in &files {
        if let Ok(meta) = f.metadata() { total_bytes += meta.len(); }
        if f.metadata().map(|m| m.len()).unwrap_or(0) > 2_000_000 { continue; }
        let Ok(text) = fs::read_to_string(f) else { continue };
        for (cls, pats) in classes() {
            for pat in pats {
                if text.contains(pat) {
                    hits.entry(cls.to_string()).or_default()
                        .push(format!("{} :: {}", f.display(), pat));
                    break;
                }
            }
        }
    }
    fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"") }
    println!("{{\"root\": \"{}\", \"files_total\": {}, \"bytes_total\": {}, \"class_file_hits\": {{", esc(&args[1]), files.len(), total_bytes);
    for (k, v) in &hits { println!("  \"{}\": {},", esc(k), v.len()); }
    println!("}}, \"hits\": {{");
    for (k, v) in &hits {
        println!("  \"{}\": [", esc(k));
        for h in v.iter().take(40) { println!("    \"{}\",", esc(h)); }
        println!("  ],");
    }
    println!("}}}}");
}
