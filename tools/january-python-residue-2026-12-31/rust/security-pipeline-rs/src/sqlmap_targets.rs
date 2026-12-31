//! Port of sqlmap_targets.py — derive sqlmap-urls.txt / sqlmap-posts.tsv
//! from the scan-target endpoint manifest. Follows the Python code (every
//! GET endpoint is emitted, not only the query-carrying subset the
//! docstring describes).

use pyjson::{Json, dumps, parse, py_str};

use crate::argparse::{Opt, Spec, parse as parse_args};
use crate::help::{SQLMAP_HELP, SQLMAP_USAGE};
use crate::util::read_text;

const SPEC: Spec = Spec {
    prog: "sqlmap_targets.py",
    usage: SQLMAP_USAGE,
    help: SQLMAP_HELP,
    opts: &[
        Opt { name: "--manifest", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--base", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--urls", choices: None, required: true, is_flag: false, default: None },
        Opt { name: "--posts", choices: None, required: true, is_flag: false, default: None },
    ],
    positional: None,
};

pub fn run(args: &[String]) -> i32 {
    let parsed = parse_args(&SPEC, args);
    let manifest_path = parsed.get("--manifest").expect("required").to_string();
    let base_arg = parsed.get("--base").expect("required").to_string();
    let urls_path = parsed.get("--urls").expect("required").to_string();
    let posts_path = parsed.get("--posts").expect("required").to_string();

    let manifest = match read_text(&manifest_path).map_err(|e| e).and_then(|text| {
        parse(&text).map_err(|e| e.display())
    }) {
        Ok(manifest) => manifest,
        Err(error) => {
            // Python lets this propagate (traceback, exit 1).
            eprintln!("sqlmap_targets: {}", error);
            return 1;
        }
    };
    let endpoints = match manifest.get("endpoints") {
        Some(value) if value.truthy() => match value {
            Json::Arr(items) => items.clone(),
            _ => vec![],
        },
        _ => vec![],
    };
    if endpoints.is_empty() {
        eprintln!("sqlmap_targets: manifest has no endpoints — was scan-target booted?");
        return 1;
    }

    let base = base_arg.trim_end_matches('/');
    let mut urls: Vec<String> = Vec::new();
    let mut posts: Vec<(String, String, String)> = Vec::new();
    for endpoint in &endpoints {
        let method = endpoint.get("method").cloned().unwrap_or(Json::Null);
        // Python: endpoint.get("path") or "" — falsy (incl. null) becomes "".
        let path = match endpoint.get("path") {
            Some(value) if value.truthy() => py_str(value),
            _ => String::new(),
        };
        let query = match endpoint.get("query") {
            Some(value) if value.truthy() => py_str(value),
            _ => String::new(),
        };
        let full = format!("{}{}{}", base, path, if query.is_empty() { String::new() } else { format!("?{}", query) });
        if method.py_eq(&Json::Str("GET".to_string())) {
            urls.push(full);
        } else if method.py_eq(&Json::Str("POST".to_string())) {
            let body_value = endpoint.get("body").cloned().unwrap_or(Json::Null);
            let body = if body_value.truthy() {
                py_str(&body_value)
            } else {
                dumps(&parse(r#"{"title": "scan-probe", "views": 1, "published": true}"#).expect("static json"))
            };
            let ident = endpoint
                .get("id")
                .map(py_str)
                .unwrap_or_else(|| "post".to_string());
            posts.push((ident, full, body));
        }
    }

    if let Err(error) = std::fs::write(&urls_path, format!("{}\n", urls.join("\n"))) {
        eprintln!("sqlmap_targets: {}", crate::util::os_error_display(&error, &urls_path));
        return 1;
    }
    let posts_text = posts
        .iter()
        .map(|(ident, url, body)| format!("{}\t{}\t{}", ident, url, body))
        .collect::<Vec<_>>()
        .join("\n");
    if let Err(error) = std::fs::write(&posts_path, format!("{}\n", posts_text)) {
        eprintln!("sqlmap_targets: {}", crate::util::os_error_display(&error, &posts_path));
        return 1;
    }

    println!(
        "sqlmap_targets: {} GET url(s), {} POST target(s) from {} fixture endpoint(s)",
        urls.len(),
        posts.len(),
        endpoints.len()
    );
    for url in &urls {
        println!("sqlmap_targets: GET {}", url);
    }
    for (ident, url, _) in &posts {
        println!("sqlmap_targets: POST {} ({})", url, ident);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn targets_from_manifest() {
        let dir = std::env::temp_dir().join(format!("sqlmap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("endpoints.json");
        let mut f = std::fs::File::create(&manifest).unwrap();
        f.write_all(
            br#"{"endpoints": [{"id": "list", "method": "GET", "path": "/items", "query": "limit=10"}, {"id": "make", "method": "POST", "path": "/items"}, {"id": "ping", "method": "GET", "path": "/ping"}]}"#,
        )
        .unwrap();
        let urls = dir.join("urls.txt");
        let posts = dir.join("posts.tsv");
        let rc = run(&[
            "--manifest".into(),
            manifest.to_string_lossy().into_owned(),
            "--base".into(),
            "http://127.0.0.1:8057/".into(),
            "--urls".into(),
            urls.to_string_lossy().into_owned(),
            "--posts".into(),
            posts.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0);
        assert_eq!(
            std::fs::read_to_string(&urls).unwrap(),
            "http://127.0.0.1:8057/items?limit=10\nhttp://127.0.0.1:8057/ping\n"
        );
        assert_eq!(
            std::fs::read_to_string(&posts).unwrap(),
            "make\thttp://127.0.0.1:8057/items\t{\"title\": \"scan-probe\", \"views\": 1, \"published\": true}\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
