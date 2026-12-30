// Non-code asset triage classifier — bounty max-coverage, asset-level run (2026-12-30).
//
// Lane limits (hard): enumerate and triage ONLY, from the dataset already in
// this pack. NO live testing of any URL/API/wildcard host, no probing,
// scanning or requesting of target hosts. Anything needing an account,
// credentials, a device, a mobile install, a purchased product or live
// interaction is classified blocked with the specific reason.
//
// Input : asset-coverage/asset-inventory.jsonl (asset_class == "triage_only")
// Output: triage-results.jsonl (one record per triage_only asset) + TRIAGE.md
//
// Every asset gets exactly one triage_class. Classification is deterministic:
// rules fire in the precedence order implemented in `classify` below, and the
// rule id that fired is recorded on each record (`rule`) so the taxonomy in
// TRIAGE.md is auditable. `suppression_allowed` is always false: a triage
// class is a routing decision, never a suppression.
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::process::exit;

fn low(s: &str) -> String {
    s.to_lowercase()
}

fn has_any(s: &str, needles: &[&str]) -> Option<String> {
    needles
        .iter()
        .find(|n| s.contains(**n))
        .map(|n| n.to_string())
}

/// Host part of a URL / wildcard / domain-like identifier, lowercased,
/// with scheme, path and leading "*." removed.
fn host_of(identifier: &str) -> String {
    let s = low(identifier.trim());
    let s = s.strip_prefix("https://").unwrap_or(&s);
    let s = s.strip_prefix("http://").unwrap_or(s);
    let s = s.split('/').next().unwrap_or("");
    let s = s.strip_prefix("*.").unwrap_or(s);
    s.trim_matches(|c| c == '*' || c == ' ').to_string()
}

fn host_labels(identifier: &str) -> Vec<String> {
    host_of(identifier)
        .split('.')
        .filter(|l| !l.is_empty() && *l != "*")
        .map(|l| l.to_string())
        .collect()
}

/// True when an identifier looks like a host / wildcard rather than a
/// free-text product name: starts with "*.", contains "://", or is a
/// single token containing a dot.
fn domain_like(identifier: &str) -> bool {
    let s = identifier.trim();
    s.starts_with("*.")
        || s.contains("://")
        || (!s.contains(' ') && s.contains('.') && !s.ends_with('.'))
}

/// Repo/org token for a SOURCE_CODE asset identifier: last path segment,
/// lowercased, wildcard markers stripped. For org-level assets
/// ("https://github.com/moonpay", "https://github.com/supabase") the last
/// segment is the org token itself.
fn code_token(asset_identifier: &str) -> String {
    let s = asset_identifier.trim().trim_end_matches('/');
    let seg = s.rsplit('/').next().unwrap_or(s);
    seg.replace('*', "").trim().to_lowercase()
}

/// Conservative duplicate-surface check (URL/WILDCARD and wildcard-shaped
/// OTHER only). Fires only when the asset is a bare host or a whole-domain
/// wildcard (example.com, *.example.com, www.example.com) whose second-level
/// label exactly equals the repo/org token of a SOURCE_CODE asset of the SAME
/// programme, or when a non-bare subdomain label exactly equals a specific
/// repo token of the same programme. Subdomain/product-name coincidences
/// (docs.*, careers.*, an SDK sharing the company name) do NOT fire: those
/// assets fall through to blocked_live_host_only rather than being assumed
/// covered. Returns the SOURCE_CODE asset identifier to name.
fn duplicate_surface(
    handle: &str,
    asset_type: &str,
    identifier: &str,
    code_assets: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    let is_host_asset = asset_type == "URL" || asset_type == "WILDCARD" || domain_like(identifier);
    if !is_host_asset {
        return None;
    }
    let codes = code_assets.get(handle)?;
    let labels = host_labels(identifier);
    if labels.len() < 2 {
        return None;
    }
    // Rule D1: bare host / whole-domain wildcard, SLD == code token.
    let bare = labels.len() == 2
        || (labels.len() == 3 && (labels[0] == "*" || labels[0] == "www"));
    if bare {
        let sld = &labels[labels.len() - 2];
        if sld.len() >= 4 {
            for c in codes {
                if &code_token(c) == sld {
                    return Some(c.clone());
                }
            }
        }
    }
    // Rule D2: a subdomain label == a specific repo token (not the org/SLD,
    // not a generic word) of the same programme.
    const GENERIC: &[&str] = &[
        "server", "cli", "sdk", "website", "community", "auth", "docs", "api", "app", "core",
    ];
    if labels.len() > 2 {
        let sld = labels[labels.len() - 2].clone();
        for sub in &labels[..labels.len() - 2] {
            if sub.len() < 6 || GENERIC.contains(&sub.as_str()) || *sub == sld {
                continue;
            }
            for c in codes {
                if &code_token(c) == sub {
                    return Some(c.clone());
                }
            }
        }
    }
    None
}

/// Explicit account evidence in the programme's own scope text (the asset's
/// instruction excerpt). Only strong phrases count.
fn account_evidence(instruction_l: &str) -> Option<String> {
    has_any(
        instruction_l,
        &[
            "self sign-up",
            "self signup",
            "sign up",
            "sign-up",
            "signup",
            "register on",
            "register at",
            "registration is required",
            "create an account",
            "create account",
            "requires an account",
            "need an account",
            "must be logged in",
            "log in to",
            "sign in to",
        ],
    )
}

/// Account evidence in the identifier itself: an auth/login/portal/dashboard/
/// console/account host label, or (for free-text OTHER names) a portal /
/// dashboard / console word. The surface is an authenticated console by name.
fn identifier_account_signal(asset_type: &str, identifier: &str) -> bool {
    if asset_type == "URL" || asset_type == "WILDCARD" || asset_type == "API" || domain_like(identifier)
    {
        let labels = host_labels(identifier);
        return labels
            .iter()
            .any(|l| ["auth", "login", "portal", "dashboard", "console", "account", "accounts"].contains(&l.as_str()));
    }
    let l = low(identifier);
    [" portal", "portal ", "dashboard", "console"]
        .iter()
        .any(|w| l.contains(w))
        || l.starts_with("portal")
}

struct Verdict {
    class: &'static str,
    rule: &'static str,
    reason: String,
    duplicate_of: Option<String>,
}

fn v(class: &'static str, rule: &'static str, reason: String) -> Verdict {
    Verdict {
        class,
        rule,
        reason,
        duplicate_of: None,
    }
}

fn classify(
    rec: &Value,
    code_assets: &BTreeMap<String, Vec<String>>,
    programme_has_code: bool,
) -> Verdict {
    let handle = rec["handle"].as_str().unwrap_or("");
    let programme = rec["programme"].as_str().unwrap_or("");
    let atype = rec["asset_type"].as_str().unwrap_or("");
    let ident = rec["asset_identifier"].as_str().unwrap_or("");
    let instr = rec["instruction_excerpt"].as_str().unwrap_or("");
    let instr_l = low(instr);
    let ident_l = low(ident);
    let code_note = if programme_has_code {
        "the programme has SOURCE_CODE assets, but none that is this asset's local-code route"
    } else {
        "the programme has no SOURCE_CODE asset in the inventory (non-code-only programme)"
    };

    // ---- R1: type-level hard blocks -------------------------------------
    match atype {
        "HARDWARE" => {
            return v(
                "blocked_hardware_or_device",
                "R01_hardware_type",
                format!("HARDWARE asset: testing requires physical access to the named hardware/device, which this dataset-only lane does not have; no live or device testing was performed."),
            )
        }
        "APPLE_STORE_APP_ID" | "GOOGLE_PLAY_APP_ID" | "WINDOWS_APP_STORE_APP_ID" | "OTHER_APK" => {
            return v(
                "blocked_mobile_install",
                "R02_store_app_id_type",
                format!("Store app ID / APK asset ({atype}): testing requires installing the app from its store (or sideloading the APK) on a device/emulator and interacting with it; no install or device interaction was performed in this lane."),
            )
        }
        "SMART_CONTRACT" => {
            return v(
                "informational_out_of_local_scope",
                "R03_smart_contract_type",
                format!("SMART_CONTRACT asset: meaningful review/testing needs a chain environment (node, fork/testnet, deployed-contract state) outside this dataset-only local scope; classified informational, not attacked."),
            )
        }
        "AI_MODEL" => {
            return v(
                "informational_out_of_local_scope",
                "R04_ai_model_type",
                format!("AI_MODEL asset: testing a hosted model requires live interaction with the model endpoint; no local route exists in this lane and no live interaction was performed; classified informational, not attacked."),
            )
        }
        "CIDR" => {
            return v(
                "informational_out_of_local_scope",
                "R05_cidr_type",
                format!("CIDR asset: a network range, not a locally testable artefact; any use would be live network probing, which this lane is not authorised to perform; classified informational, not attacked."),
            )
        }
        _ => {}
    }

    // ---- R2: identifier-pattern blocks (any remaining type) -------------
    if ident_l.starts_with("asn")
        || ident_l.contains("asn:")
        || ident_l.split('/').count() == 2 && ident_l.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) && ident_l.contains('.')
    {
        return v(
            "informational_out_of_local_scope",
            "R06_asn_or_cidr_identifier",
            format!("Identifier names an ASN / IP range rather than a locally testable artefact; any use would be live network probing, which this lane is not authorised to perform; classified informational, not attacked."),
        );
    }
    if ident_l.contains("smart contract") || ident_l.starts_with("0x") {
        return v(
            "informational_out_of_local_scope",
            "R07_smart_contract_identifier",
            format!("Identifier names a smart contract / on-chain address: review needs a chain environment outside this dataset-only local scope; classified informational, not attacked."),
        );
    }
    if ident_l.contains("hardware") {
        return v(
            "blocked_hardware_or_device",
            "R08_hardware_identifier",
            format!("Identifier names a hardware surface: testing requires physical access to the device, which this dataset-only lane does not have."),
        );
    }
    if has_any(
        &ident_l,
        &[
            "mobile app",
            "mobile apps",
            "for mobile",
            "ios app",
            "android apk",
            "android app",
        ],
    )
    .is_some()
    {
        return v(
            "blocked_mobile_install",
            "R09_mobile_identifier",
            format!("Identifier names a mobile app surface: testing requires installing the app on a device/emulator; no install or device interaction was performed in this lane."),
        );
    }

    // ---- R2b: downloadable executables ----------------------------------
    // Checked before the host-shaped route: executable identifiers are
    // sometimes download URLs (e.g. packagecloud links) or bare filenames
    // (Foo.exe), and neither makes the asset a live host.
    if atype == "DOWNLOADABLE_EXECUTABLES" {
        if let Some(ev) = account_evidence(&instr_l) {
            return v(
                "blocked_needs_account",
                "R12_account_evidence_instruction",
                format!("Downloadable executable whose own scope text requires account access (matched phrase: \"{ev}\") before use; this lane holds no programme account and downloaded/installed nothing."),
            );
        }
        return v(
            "triage_complete_no_local_route",
            "R15_downloadable_executable",
            format!("Downloadable binary: binary/install testing is outside this dataset-only lane (nothing was downloaded or installed), and the inventory gives this asset no local source-code route of its own. Triaged; not attacked."),
        );
    }

    // ---- R3: repository / package URLs typed as non-code ----------------
    if ident_l.contains("npmjs.com/package")
        || ident_l.contains("chrome.google.com/webstore")
        || ident_l.contains("microsoft.com/en-us/p/")
        || ((ident_l.contains("github.com/") || ident_l.contains("gitlab.com/"))
            && atype == "OTHER")
    {
        return v(
            "triage_complete_no_local_route",
            "R10_package_or_repo_typed_other",
            format!("Repository/package/store listing named as {atype}: it is a code-or-package surface, not a live host; any code review of it belongs to the code-pipeline lane, and this non-code lane has no further local action for it. Triaged; not attacked by this lane."),
        );
    }

    // ---- R4: host-shaped assets (URL / WILDCARD / API-URL / domain-like) -
    let host_shaped = atype == "URL" || atype == "WILDCARD" || (atype == "API" && domain_like(ident)) || domain_like(ident);
    if host_shaped {
        if let Some(code) = duplicate_surface(handle, atype, ident, code_assets) {
            return Verdict {
                class: "informational_duplicate_surface",
                rule: "R11_duplicate_surface",
                reason: format!("Bare/whole-domain host (or repo-named subdomain) for the same product surface already inventoried as a SOURCE_CODE asset of programme {programme}: {code}. The host merely names that surface; it adds no separate local route. Informational only — suppression_allowed remains false and the code asset itself is unaffected."),
                duplicate_of: Some(code),
            };
        }
        if let Some(ev) = account_evidence(&instr_l) {
            return v(
                "blocked_needs_account",
                "R12_account_evidence_instruction",
                format!("Live host/API surface whose own scope text requires account access (matched phrase: \"{ev}\"); this lane holds no programme account or credentials and performed no live interaction."),
            );
        }
        if identifier_account_signal(atype, ident) {
            return v(
                "blocked_needs_account",
                "R13_account_signal_identifier",
                format!("Host label names an authenticated surface (auth/login/portal/dashboard/console/account): testing requires programme account credentials, which this lane does not hold; no live interaction was performed."),
            );
        }
        return v(
            "blocked_live_host_only",
            "R14_live_host_only",
            format!("In-scope live host surface: testing it would be live interaction with a target host, which this lane is not authorised to perform, and {code_note}. No request was made to this host."),
        );
    }

    // ---- R5: API assets with non-URL identifiers -------------------------
    if atype == "API" {
        if let Some(ev) = account_evidence(&instr_l) {
            return v(
                "blocked_needs_account",
                "R12_account_evidence_instruction",
                format!("API surface whose own scope text requires account access (matched phrase: \"{ev}\"); this lane holds no programme account, API key or credentials and performed no live interaction."),
            );
        }
        return v(
            "blocked_live_host_only",
            "R14_live_host_only",
            format!("In-scope API surface: testing it requires live calls to a target host (and in practice API credentials), which this lane is not authorised to perform, and {code_note}. No API call was made."),
        );
    }

    // ---- R7: remaining OTHER ---------------------------------------------
    // Generic placeholders and finding-category labels name no concrete
    // testable surface at all.
    let generic = ident_l.trim() == "other"
        || has_any(
            &ident_l,
            &[
                "any other",
                "any asset",
                "any semtech",
                "secondary assets",
                "primary assets",
                "miscellaneous",
                "core assets",
                "non-core",
                "non core",
                "corporate assets",
                "recent acquisitions",
                "third-party",
                "third party",
                "open scope",
                "cloud misconfigurations",
                "other non-production",
                "finnair assets",
                "leaked",
                "credentials",
                "cheats",
                "bypasses",
                "related submissions",
                "intellectual property",
                "privilege escalation",
                "subdomain takeover",
                "campaign",
                "tier ",
                "tier a",
                "tier b",
            ],
        )
        .is_some()
        || ident_l.starts_with("tier");
    if generic {
        return v(
            "triage_complete_no_local_route",
            "R16_generic_or_category_other",
            format!("Generic placeholder / finding-category label: it names no concrete, separately testable surface, so there is no local route and nothing specific to block on. Triaged; not attacked."),
        );
    }
    if let Some(ev) = account_evidence(&instr_l) {
        return v(
            "blocked_needs_account",
            "R12_account_evidence_instruction",
            format!("Named surface whose own scope text requires account access (matched phrase: \"{ev}\"); this lane holds no programme account or credentials and performed no live interaction."),
        );
    }
    if identifier_account_signal(atype, ident) {
        return v(
            "blocked_needs_account",
            "R13_account_signal_identifier",
            format!("Identifier names an authenticated portal/dashboard/console surface: testing requires programme account credentials, which this lane does not hold; no live interaction was performed."),
        );
    }
    // Default OTHER: a named hosted product/service/feature surface.
    v(
        "blocked_live_host_only",
        "R17_named_product_surface_other",
        format!("Named hosted product/service surface: testing it means live interaction with the programme's hosted service (in practice under a programme account), which this lane is not authorised to perform, and {code_note}. No live interaction was performed."),
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: triage-only-classifier <asset-inventory.jsonl> <out_dir>");
        exit(2);
    }
    let inventory_path = args[1].clone();
    let out_dir = args[2].clone();
    fs::create_dir_all(&out_dir).expect("create out dir");

    let raw = fs::read_to_string(&inventory_path).expect("read inventory");
    let mut all: Vec<Value> = Vec::new();
    for line in raw.lines() {
        if !line.trim().is_empty() {
            all.push(serde_json::from_str(line).expect("parse inventory line"));
        }
    }

    // SOURCE_CODE assets per programme (for the duplicate-surface rule and
    // the per-programme code-pipeline flag).
    let mut code_assets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in &all {
        if r["asset_class"].as_str() == Some("code_pipeline") {
            code_assets
                .entry(r["handle"].as_str().unwrap_or("").to_string())
                .or_default()
                .push(r["asset_identifier"].as_str().unwrap_or("").to_string());
        }
    }
    let total_programmes: BTreeSet<String> = all
        .iter()
        .map(|r| r["handle"].as_str().unwrap_or("").to_string())
        .collect();

    let tri: Vec<&Value> = all
        .iter()
        .filter(|r| r["asset_class"].as_str() == Some("triage_only"))
        .collect();

    let mut out_jsonl = String::new();
    let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_class_type: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    // handle -> (programme, has_code, total, class counts)
    let mut per_prog: BTreeMap<String, (String, bool, usize, BTreeMap<String, usize>)> =
        BTreeMap::new();
    let mut duplicates: Vec<(String, String, String)> = Vec::new(); // handle, ident, code asset

    for r in &tri {
        let handle = r["handle"].as_str().unwrap_or("").to_string();
        let has_code = code_assets.contains_key(&handle);
        let verdict = classify(r, &code_assets, has_code);
        *by_class.entry(verdict.class.to_string()).or_default() += 1;
        *by_type
            .entry(r["asset_type"].as_str().unwrap_or("").to_string())
            .or_default() += 1;
        *by_class_type
            .entry((
                verdict.class.to_string(),
                r["asset_type"].as_str().unwrap_or("").to_string(),
            ))
            .or_default() += 1;
        *by_rule.entry(verdict.rule.to_string()).or_default() += 1;
        if let Some(d) = &verdict.duplicate_of {
            duplicates.push((
                handle.clone(),
                r["asset_identifier"].as_str().unwrap_or("").to_string(),
                d.clone(),
            ));
        }
        let entry = per_prog.entry(handle.clone()).or_insert_with(|| {
            (
                r["programme"].as_str().unwrap_or("").to_string(),
                has_code,
                0,
                BTreeMap::new(),
            )
        });
        entry.2 += 1;
        *entry.3.entry(verdict.class.to_string()).or_default() += 1;

        let rec = json!({
            "handle": handle,
            "programme": r["programme"],
            "asset_identifier": r["asset_identifier"],
            "asset_type": r["asset_type"],
            "triage_class": verdict.class,
            "rule": verdict.rule,
            "reason": verdict.reason,
            "has_code_pipeline_asset": has_code,
            "duplicate_of_source_code_asset": verdict.duplicate_of,
            "suppression_allowed": false
        });
        out_jsonl.push_str(&serde_json::to_string(&rec).unwrap());
        out_jsonl.push('\n');
    }
    fs::write(format!("{out_dir}/triage-results.jsonl"), &out_jsonl).expect("write results");

    // ---------------- TRIAGE.md (generated, never hand-edited) -----------
    let classes: Vec<&str> = vec![
        "blocked_needs_account",
        "blocked_live_host_only",
        "blocked_hardware_or_device",
        "blocked_mobile_install",
        "informational_duplicate_surface",
        "informational_out_of_local_scope",
        "triage_complete_no_local_route",
    ];
    let rule_desc: BTreeMap<&str, &str> = [
        ("R01_hardware_type", "HARDWARE asset_type — needs physical device access"),
        ("R02_store_app_id_type", "APPLE_STORE_APP_ID / GOOGLE_PLAY_APP_ID / WINDOWS_APP_STORE_APP_ID / OTHER_APK — needs store install on a device/emulator"),
        ("R03_smart_contract_type", "SMART_CONTRACT asset_type — needs a chain environment"),
        ("R04_ai_model_type", "AI_MODEL asset_type — hosted model, live interaction only"),
        ("R05_cidr_type", "CIDR asset_type — network range, live probing only"),
        ("R06_asn_or_cidr_identifier", "OTHER identifier naming an ASN / IP range"),
        ("R07_smart_contract_identifier", "OTHER identifier naming a smart contract / on-chain address"),
        ("R08_hardware_identifier", "OTHER identifier naming a hardware surface"),
        ("R09_mobile_identifier", "OTHER identifier naming a mobile app surface"),
        ("R10_package_or_repo_typed_other", "Repository/package/store URL typed OTHER — code-pipeline lane's surface, no non-code local action"),
        ("R11_duplicate_surface", "Bare/whole-domain host (or repo-named subdomain) duplicating a same-programme SOURCE_CODE surface"),
        ("R12_account_evidence_instruction", "Scope text (instruction excerpt) explicitly requires signup/account access"),
        ("R13_account_signal_identifier", "Identifier itself names an authenticated surface (auth/login/portal/dashboard/console/account)"),
        ("R14_live_host_only", "Live host / API surface — live-testing lane not authorised, no local-code route for this asset"),
        ("R15_downloadable_executable", "Downloadable binary — nothing downloaded/installed in this lane, no local source route of its own"),
        ("R16_generic_or_category_other", "Generic placeholder / finding-category OTHER — no concrete surface named"),
        ("R17_named_product_surface_other", "Named hosted product/service OTHER — live hosted surface, no local-code route for this asset"),
    ]
    .into_iter()
    .collect();

    let noncode_only: Vec<&String> = per_prog
        .iter()
        .filter(|(_, (_, has_code, _, _))| !has_code)
        .map(|(h, _)| h)
        .collect();
    let with_code_count = per_prog.len() - noncode_only.len();

    let mut md = String::new();
    md.push_str("# Non-code asset triage — triage_only slice (2026-12-30)\n\n");
    md.push_str("Lane: non-code asset triage, bounty max-coverage programme. Source: `asset-coverage/asset-inventory.jsonl` in this pack (dataset-only). Classifier: the Rust programme in this directory (`src/main.rs`); this file and `triage-results.jsonl` are its generated output — nothing was hand-edited at scale.\n\n");
    md.push_str("## Hard limits honoured\n\n");
    md.push_str("- **Zero live testing occurred.** No URL, API, wildcard host, CIDR or ASN named in this slice was requested, probed, scanned or otherwise interacted with. No account was created, no credentials were used, no app was installed, no binary was downloaded, and no device was touched. Classification used only the inventory records (the programmes' public HackerOne scope text already in the dataset) — no new data was fetched from any target.\n");
    md.push_str("- **Triaged is NOT attacked.** Every record below is a routing/blocking decision. No asset in this slice was attacked, tested, or verified by this lane, and no finding is claimed for any of them.\n");
    md.push_str("- `suppression_allowed=false` on every record: a triage class routes work, it never suppresses a surface. In particular `informational_duplicate_surface` does not close the named SOURCE_CODE asset, which stays with the code-pipeline lane.\n\n");

    md.push_str("## Totals\n\n");
    md.push_str(&format!(
        "- triage_only assets classified: **{}** (every triage_only asset in the inventory; exactly one class each)\n",
        tri.len()
    ));
    md.push_str(&format!(
        "- programmes represented in this slice: **{}** of {} programmes in the inventory (the other {} are SOURCE_CODE-only and have no triage_only assets)\n",
        per_prog.len(),
        total_programmes.len(),
        total_programmes.len() - per_prog.len()
    ));
    md.push_str(&format!(
        "- programmes in this slice WITH at least one code-pipeline (SOURCE_CODE) asset: **{}** — their non-code assets ride on a cycled programme\n",
        with_code_count
    ));
    md.push_str(&format!(
        "- programmes in this slice that are **non-code-only** (no SOURCE_CODE asset at all): **{}** — {}\n\n",
        noncode_only.len(),
        noncode_only
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ));

    md.push_str("## Counts by triage class\n\n| triage_class | count |\n|---|---|\n");
    for c in &classes {
        md.push_str(&format!(
            "| {} | {} |\n",
            c,
            by_class.get(*c).copied().unwrap_or(0)
        ));
    }
    md.push_str(&format!("| **total** | **{}** |\n\n", tri.len()));

    md.push_str("## Counts by asset type\n\n| asset_type | count |\n|---|---|\n");
    for (t, n) in &by_type {
        md.push_str(&format!("| {} | {} |\n", t, n));
    }
    md.push_str(&format!("| **total** | **{}** |\n\n", tri.len()));

    md.push_str("## Class × type matrix\n\n| triage_class | asset_type | count |\n|---|---|---|\n");
    for c in &classes {
        for (t, _) in &by_type {
            let n = by_class_type
                .get(&(c.to_string(), t.clone()))
                .copied()
                .unwrap_or(0);
            if n > 0 {
                md.push_str(&format!("| {} | {} | {} |\n", c, t, n));
            }
        }
    }
    md.push('\n');

    md.push_str("## Blocked-reason taxonomy (rule that fired)\n\nEvery record carries the `rule` id that produced its class; counts therefore sum to the slice total. Rules fire in the precedence order R01→R17 as implemented in `src/main.rs` (type-level blocks first, then identifier patterns, then the conservative duplicate check, then account evidence, then live-host, then no-local-route).\n\n| rule | count | meaning |\n|---|---:|---|\n");
    for (rule, desc) in &rule_desc {
        md.push_str(&format!(
            "| {} | {} | {} |\n",
            rule,
            by_rule.get(*rule).copied().unwrap_or(0),
            desc
        ));
    }
    md.push('\n');

    md.push_str("## Duplicate-surface matches (informational)\n\n");
    md.push_str("Rule R11 is deliberately conservative: it fires only for a bare host / whole-domain wildcard whose second-level label exactly equals a same-programme SOURCE_CODE repo/org token, or a subdomain label exactly equal to a specific same-programme repo token. Subdomain and product-name coincidences (docs.*, careers.*, SDKs sharing the company name) do **not** fire — those assets are classified `blocked_live_host_only` instead of being assumed covered. Non-match therefore does not prove a host is uncovered; it only means this lane did not claim the duplicate.\n\n");
    md.push_str("| handle | asset_identifier | SOURCE_CODE asset of the same programme |\n|---|---|---|\n");
    for (h, ident, code) in &duplicates {
        md.push_str(&format!("| {} | {} | {} |\n", h, ident, code));
    }
    md.push_str(&format!("\nTotal duplicate-surface records: {}\n\n", duplicates.len()));

    md.push_str("## Per-programme roll-up\n\n`has_code_pipeline_asset` = the programme has at least one SOURCE_CODE asset in the inventory, so its non-code assets ride on a programme the code-pipeline lane cycles. `non-code-only` programmes have no such asset.\n\n");
    md.push_str("| handle | programme | triage_only assets | has_code_pipeline_asset |");
    for c in &classes {
        md.push_str(&format!(" {} |", c));
    }
    md.push_str("\n|---|---|---:|---|");
    for _ in &classes {
        md.push_str("---:|");
    }
    md.push('\n');
    for (h, (prog, has_code, total, counts)) in &per_prog {
        md.push_str(&format!(
            "| {} | {} | {} | {} |",
            h,
            prog,
            total,
            if *has_code { "yes" } else { "no — non-code-only" }
        ));
        for c in &classes {
            md.push_str(&format!(" {} |", counts.get(*c).copied().unwrap_or(0)));
        }
        md.push('\n');
    }

    md.push_str("\n## Method in one paragraph\n\nDeterministic precedence, dataset fields only (`asset_type`, `asset_identifier`, `instruction_excerpt`, same-programme SOURCE_CODE inventory): HARDWARE → hardware block; store app IDs / APK → mobile-install block; SMART_CONTRACT / AI_MODEL / CIDR types and ASN/CIDR/smart-contract identifiers → out-of-local-scope informational; downloadable executables → account evidence, then no-local-route (checked before the host route, since executable identifiers are sometimes download URLs or .exe filenames); repository/package URLs typed OTHER → no-local-route (code lane's surface); host-shaped assets → conservative duplicate check, then explicit account evidence in scope text or an authenticated-surface identifier, then live-host block; non-URL APIs → account evidence, then live-host block; remaining OTHER → generic/category labels to no-local-route, account evidence/signal next, and named hosted product surfaces to live-host block (with the per-asset note of whether the programme has any code asset at all). Reasons on each record state the specific blocker for that asset.\n");
    fs::write(format!("{out_dir}/TRIAGE.md"), &md).expect("write TRIAGE.md");

    println!(
        "classified {} triage_only assets across {} programmes ({} non-code-only)",
        tri.len(),
        per_prog.len(),
        noncode_only.len()
    );
    for c in &classes {
        println!("  {} = {}", c, by_class.get(*c).copied().unwrap_or(0));
    }
}
