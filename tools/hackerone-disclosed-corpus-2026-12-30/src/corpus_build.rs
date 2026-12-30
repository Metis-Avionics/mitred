// corpus_build.rs — HackerOne disclosed-reports corpus: medallion build + Gate D matcher.
// Std-only Rust (Leo's no-Python rule). Build:
//   rustc -O src/corpus_build.rs -o corpus_build
// Run (from pack root):
//   ./corpus_build build  dataset/bronze_feed_data.csv <max-coverage dataset dir> dataset/
//   ./corpus_build match  dataset/gold_matched_set.jsonl <candidate.json>
// Bronze = the raw public feed, byte-identical. Silver = normalised rows.
// Gold = rows for in-scope programmes (Vercel + the 56 attackable-now
// candidates) plus verified seed rows absent from the feed.
// Gate D matching is identical regardless of candidate lead source
// (manual, mitred cycle, or a Crossfyre engine lead); provenance is
// recorded on the match record, never used to weight the score.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::process::exit;

// ---------- minimal CSV parser (RFC4180 quoting) ----------
fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_q = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_q {
            if c == '"' {
                if chars.peek() == Some(&'"') { chars.next(); field.push('"'); }
                else { in_q = false; }
            } else { field.push(c); }
        } else {
            match c {
                '"' => in_q = true,
                ',' => { row.push(std::mem::take(&mut field)); }
                '\n' => { row.push(std::mem::take(&mut field)); rows.push(std::mem::take(&mut row)); }
                '\r' => {}
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() { row.push(field); rows.push(row); }
    rows.into_iter().filter(|r| !(r.len() == 1 && r[0].trim().is_empty())).collect()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn tokens(text: &str) -> BTreeSet<String> {
    const STOP: &[&str] = &["the","a","an","of","to","in","on","via","with","and","or","for","is","are","when","from","into","by","at","as","it","its","this","that","an","be","can","could","allows","allow","leading","due","using","used","use"];
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() > 1 && !STOP.contains(t))
        .map(|t| t.to_string())
        .collect()
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() { return 0.0; }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    inter / union
}

#[derive(Clone)]
struct Report {
    id: String,
    programme_name: String,
    handle: String,
    title: String,
    weakness: String,
    state: String,
    disclosed: String,
    asset: String,
    source: String,
}

fn report_json(r: &Report) -> String {
    format!(
        "{{\"report_id\":\"{}\",\"programme\":\"{}\",\"programme_handle\":\"{}\",\"title\":\"{}\",\"weakness\":\"{}\",\"state\":\"{}\",\"disclosed_date\":\"{}\",\"asset\":\"{}\",\"url\":\"https://hackerone.com/reports/{}\",\"source\":\"{}\"}}",
        json_escape(&r.id), json_escape(&r.programme_name), json_escape(&r.handle),
        json_escape(&r.title), json_escape(&r.weakness), json_escape(&r.state),
        json_escape(&r.disclosed), json_escape(&r.asset), json_escape(&r.id),
        json_escape(&r.source))
}

// Verified seed rows: present in HackerOne's own record (signed-in check,
// 2026-12-30) and in the retry lane's gate records, ABSENT from the public
// feed — the coverage blind spot this corpus exists to name.
fn seed_reports() -> Vec<Report> {
    vec![
        Report {
            id: "3884838".into(), programme_name: "Vercel".into(), handle: "vercel".into(),
            title: "Next.js self-hosted image optimizer builds a delimiter-free cache key, so two different remote images collide on one entry — cross-user image cache poisoning".into(),
            weakness: "".into(), state: "Informative".into(), disclosed: "2026-07-23".into(),
            asset: "https://github.com/vercel/next.js".into(),
            source: "verified-seed (signed-in HackerOne check 2026-12-30); NOT in public feed".into(),
        },
        Report {
            id: "3750161".into(), programme_name: "Vercel".into(), handle: "vercel".into(),
            title: "Turborepo leaks cached credentials to untrusted tasks — Strict Mode fails to filter env vars when cache is enabled".into(),
            weakness: "".into(), state: "Informative".into(), disclosed: "2026-05-21".into(),
            asset: "https://github.com/vercel/turborepo".into(),
            source: "verified-seed (signed-in HackerOne check 2026-12-30); NOT in public feed".into(),
        },
    ]
}

fn build(bronze_path: &str, mc_dir: &str, out_dir: &str) {
    let raw = fs::read_to_string(bronze_path).unwrap_or_else(|e| { eprintln!("bronze read: {e}"); exit(1) });
    let rows = parse_csv(&raw);
    let header = rows[0].clone();
    let idx = |name: &str| header.iter().position(|h| h == name).unwrap_or_else(|| { eprintln!("missing col {name}"); exit(1) });
    let (ip, it, il, iu, ib, iv) = (idx("program"), idx("title"), idx("link"), idx("upvotes"), idx("bounty"), idx("vuln_type"));

    // name -> handle map from the max-coverage programme directory (421 rows)
    let prows = parse_csv(&fs::read_to_string(format!("{mc_dir}/hackerone_programs.csv")).expect("programs csv"));
    let ph = prows[0].clone();
    let (pn, phn) = (ph.iter().position(|h| h == "name").unwrap(), ph.iter().position(|h| h == "handle").unwrap());
    let mut handle_of: HashMap<String, String> = HashMap::new();
    for r in &prows[1..] { handle_of.insert(r[pn].to_lowercase(), r[phn].clone()); }

    // in-scope set: Vercel + the 56 candidates (name/handle from ranking.csv)
    let rrows = parse_csv(&fs::read_to_string(format!("{mc_dir}/ranking.csv")).expect("ranking csv"));
    let rh = rrows[0].clone();
    let (rn, rhn) = (rh.iter().position(|h| h == "name").unwrap(), rh.iter().position(|h| h == "handle").unwrap());
    let mut in_scope: BTreeMap<String, String> = BTreeMap::new(); // lowercase name -> handle
    in_scope.insert("vercel".into(), "vercel".into());
    for r in &rrows[1..] { in_scope.insert(r[rn].to_lowercase(), r[rhn].clone()); }

    // ---- SILVER: normalise every bronze row ----
    let mut silver: Vec<Report> = Vec::new();
    for r in &rows[1..] {
        if r.len() < header.len() { continue; }
        let id = r[il].split('/').last().unwrap_or("").trim().to_string();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) { continue; }
        let handle = handle_of.get(&r[ip].to_lowercase()).cloned().unwrap_or_default();
        silver.push(Report {
            id, programme_name: r[ip].clone(), handle,
            title: r[it].clone(), weakness: r[iv].clone(),
            state: "disclosed".into(),        // feed carries disclosed reports only; finer state not in feed
            disclosed: "".into(),              // feed carries no dates — recorded as absent, never invented
            asset: "".into(),                  // feed carries no asset field — inferred at match time, labelled
            source: "public-feed reddelexc/hackerone-reports data.csv".into(),
        });
        let _ = (iu, ib); // upvotes/bounty retained in bronze; not Gate D match fields
    }
    let mut silver_out = String::new();
    for r in &silver { silver_out.push_str(&report_json(r)); silver_out.push('\n'); }
    fs::write(format!("{out_dir}/silver_normalised.jsonl"), &silver_out).expect("write silver");

    // ---- GOLD: in-scope subset + verified seeds, deduped by id ----
    let mut gold: BTreeMap<String, Report> = BTreeMap::new();
    let mut per_programme: BTreeMap<String, usize> = BTreeMap::new();
    for r in &silver {
        if let Some(h) = in_scope.get(&r.programme_name.to_lowercase()) {
            let mut g = r.clone();
            if g.handle.is_empty() { g.handle = h.clone(); }
            *per_programme.entry(g.programme_name.clone()).or_default() += 1;
            gold.insert(g.id.clone(), g);
        }
    }
    let feed_gold = gold.len();
    for s in seed_reports() { gold.entry(s.id.clone()).or_insert(s); }
    let mut gold_out = String::new();
    for r in gold.values() { gold_out.push_str(&report_json(r)); gold_out.push('\n'); }
    fs::write(format!("{out_dir}/gold_matched_set.jsonl"), &gold_out).expect("write gold");

    // ---- coverage report ----
    let mut cov = String::new();
    cov.push_str("programme,handle,in_scope,gold_rows,coverage\n");
    let mut covered = 0usize;
    for (name, handle) in &in_scope {
        let n = silver.iter().filter(|r| &r.programme_name.to_lowercase() == name).count();
        let flag = if n > 0 { covered += 1; "feed-covered" } else { "no-feed-rows (absence is NOT zero attention)" };
        let disp = silver.iter().find(|r| &r.programme_name.to_lowercase() == name).map(|r| r.programme_name.clone()).unwrap_or_else(|| name.clone());
        cov.push_str(&format!("\"{}\",{},{},{},{}\n", disp.replace('"', "\"\""), handle, true, n, flag));
    }
    fs::write(format!("{out_dir}/coverage.csv"), &cov).expect("write coverage");

    println!("bronze_rows={}", rows.len() - 1);
    println!("silver_rows={}", silver.len());
    println!("gold_rows_feed={}", feed_gold);
    println!("gold_rows_total={}", gold.len());
    println!("in_scope_programmes={}", in_scope.len());
    println!("in_scope_with_feed_rows={}", covered);
    let mut top: Vec<(&String, &usize)> = per_programme.iter().collect();
    top.sort_by(|a, b| b.1.cmp(a.1));
    for (k, v) in top.iter().take(8) { println!("gold_by_programme {}={}", k, v); }
}

// ---------- Gate D matcher ----------
fn field<'a>(obj: &'a str, key: &str) -> String {
    // tiny extractor for flat "key":"value" JSON (our own candidate files)
    let pat = format!("\"{key}\"");
    if let Some(pos) = obj.find(&pat) {
        let rest = &obj[pos + pat.len()..];
        if let Some(colon) = rest.find(':') {
            let rest = rest[colon + 1..].trim_start();
            if let Some(stripped) = rest.strip_prefix('"') {
                let mut out = String::new();
                let mut esc = false;
                for c in stripped.chars() {
                    if esc { out.push(match c { 'n' => '\n', 't' => '\t', _ => c }); esc = false; }
                    else if c == '\\' { esc = true; }
                    else if c == '"' { break; }
                    else { out.push(c); }
                }
                return out;
            }
        }
    }
    String::new()
}

fn match_cmd(gold_path: &str, candidate_path: &str) {
    let gold_text = fs::read_to_string(gold_path).expect("gold read");
    let cand_text = fs::read_to_string(candidate_path).expect("candidate read");
    let cand_title = field(&cand_text, "title");
    let cand_weak = field(&cand_text, "weakness");
    let cand_asset = field(&cand_text, "asset");
    let cand_prog = field(&cand_text, "programme_handle");
    let lead_source = field(&cand_text, "lead_source"); // provenance only; never weights the score
    let cand_tokens = tokens(&format!("{cand_title} {cand_weak}"));
    let cand_asset_tokens = tokens(&cand_asset);

    let mut scored: Vec<(f64, String, String, String, Vec<String>, Vec<String>)> = Vec::new();
    for line in gold_text.lines() {
        if line.trim().is_empty() { continue; }
        let id = field(line, "report_id");
        let handle = field(line, "programme_handle");
        if !cand_prog.is_empty() && handle != cand_prog { continue; }
        let title = field(line, "title");
        let weak = field(line, "weakness");
        let asset = field(line, "asset");
        let rtoks = tokens(&format!("{title} {weak}"));
        let mut score = jaccard(&cand_tokens, &rtoks);
        // asset overlap boost (asset is a Gate D fingerprint leg)
        if !asset.is_empty() && !cand_asset_tokens.is_empty() {
            let atoks = tokens(&asset);
            score += 0.25 * jaccard(&cand_asset_tokens, &atoks);
        }
        // weakness exact-match boost
        if !cand_weak.is_empty() && cand_weak == weak { score += 0.15; }
        let shared: Vec<String> = cand_tokens.intersection(&rtoks).cloned().collect();
        let differing: Vec<String> = cand_tokens.difference(&rtoks).cloned().collect();
        scored.push((score, id, title, weak, shared, differing));
    }
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap());
    println!("candidate_title={cand_title}");
    println!("lead_source={}", if lead_source.is_empty() { "unspecified".into() } else { lead_source });
    println!("gate_d_matching=identical-regardless-of-lead-source");
    for (i, (s, id, title, weak, shared, differing)) in scored.iter().take(3).enumerate() {
        println!("nearest_{} id={} similarity={:.3} weakness=\"{}\" title=\"{}\"", i + 1, id, s, weak, title);
        println!("nearest_{}_shared_tokens={}", i + 1, shared.join(","));
        println!("nearest_{}_candidate_only_tokens={}", i + 1, differing.join(","));
    }
    if let Some((s, id, _, _, _, _)) = scored.first() {
        let verdict = if *s >= 0.30 { "DUPLICATE-CANDIDATE (human confirms differing points)" } else { "NO-MATCH-IN-CORPUS (lower bound only — not proof of non-duplication)" };
        println!("top_match id={} similarity={:.3} verdict={}", id, s, verdict);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("build") => build(&args[2], &args[3], &args[4]),
        Some("match") => match_cmd(&args[2], &args[3]),
        _ => { eprintln!("usage: corpus_build build <bronze.csv> <maxcoverage_dir> <out_dir> | match <gold.jsonl> <candidate.json>"); exit(2); }
    }
}
