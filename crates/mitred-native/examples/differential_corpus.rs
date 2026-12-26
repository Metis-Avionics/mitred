//! Differential-corpus runner: native template executor over a corpus
//! directory against one loopback origin. Prints one JSON object per
//! template. Admin context injects the fixture cookie header into
//! template requests (native templates carry their own headers; the
//! corpus templates do not, so the runner adds it).
use mitred_native::http::LoopbackTarget;
use mitred_native::nuclei::{TemplateOutcome, execute, parse_template};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (corpus, origin, context) = (&args[1], &args[2], &args[3]);
    let target = LoopbackTarget::parse(origin).expect("loopback origin");
    let mut files: Vec<_> = std::fs::read_dir(corpus)
        .expect("corpus dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    files.sort();
    for path in files {
        let yaml = std::fs::read_to_string(&path).expect("template");
        let t0 = Instant::now();
        let out = match parse_template(&yaml) {
            Ok(mut template) => {
                if context == "admin"
                    && let Ok(plan) = &mut template.plan
                {
                    for req in plan.iter_mut() {
                        req.headers
                            .push(("Cookie".into(), "session=admin-fixture".into()));
                    }
                }
                match execute(&template, &target, Duration::from_millis(1000)) {
                    TemplateOutcome::Matched { requests_sent, .. } => {
                        serde_json::json!({"template": template.id, "outcome": "matched", "requests": requests_sent})
                    }
                    TemplateOutcome::NotMatched { requests_sent, .. } => {
                        serde_json::json!({"template": template.id, "outcome": "not-matched", "requests": requests_sent})
                    }
                    TemplateOutcome::Unsupported { reasons, .. } => {
                        serde_json::json!({"template": template.id, "outcome": "unsupported", "reasons": reasons})
                    }
                    TemplateOutcome::Error { detail, .. } => {
                        serde_json::json!({"template": template.id, "outcome": "error", "detail": detail})
                    }
                }
            }
            Err(e) => {
                serde_json::json!({"template": path.file_name().unwrap().to_string_lossy(), "outcome": "parse-error", "detail": e.to_string()})
            }
        };
        let mut out = out;
        out["seconds"] = serde_json::json!(t0.elapsed().as_secs_f64());
        println!("{out}");
    }
}
