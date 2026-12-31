//! Minimal emulation of CPython `argparse` for the exact shapes the
//! pipeline scripts use: long options with values, boolean flags,
//! positionals (single or `+`), `--opt=value`, unambiguous long-option
//! abbreviations (argparse's default `allow_abbrev=True`), `-h/--help`,
//! and argparse's error text + exit code 2 on misuse.

pub struct Opt {
    pub name: &'static str, // e.g. "--schema"
    pub choices: Option<&'static [&'static str]>,
    pub required: bool,
    pub is_flag: bool,
    pub default: Option<&'static str>,
}

pub struct Spec {
    pub prog: &'static str,
    pub usage: &'static str, // exact usage block from the Python --help
    pub help: &'static str,  // exact full --help text
    pub opts: &'static [Opt],
    /// (name, required, plus) — at most one positional group is used here.
    pub positional: Option<(&'static str, bool, bool)>,
}

pub struct Parsed {
    pub values: Vec<(&'static str, Option<String>)>,
    pub positional: Vec<String>,
}

impl Parsed {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v.as_deref())
    }

    pub fn flag(&self, name: &str) -> bool {
        self.values.iter().any(|(n, v)| *n == name && v.is_none())
    }
}

fn fail(spec: &Spec, message: String) -> ! {
    eprintln!("{}\n{}: error: {}", spec.usage, spec.prog, message);
    std::process::exit(2);
}

pub fn parse(spec: &Spec, args: &[String]) -> Parsed {
    let mut parsed = Parsed { values: Vec::new(), positional: Vec::new() };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut i = 0;
    let mut only_positional = false;
    while i < args.len() {
        let arg = &args[i];
        if !only_positional && arg == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        if !only_positional && (arg == "-h" || arg == "--help") {
            print!("{}", spec.help);
            std::process::exit(0);
        }
        if !only_positional && arg.starts_with("--") && arg.len() > 2 {
            let (name_part, inline_value) = match arg.find('=') {
                Some(idx) => (&arg[..idx], Some(arg[idx + 1..].to_string())),
                None => (arg.as_str(), None),
            };
            // Exact match wins; otherwise unambiguous prefix (allow_abbrev).
            let matched: Vec<&Opt> = spec
                .opts
                .iter()
                .filter(|o| o.name == name_part || o.name.starts_with(name_part))
                .collect();
            let opt = if spec.opts.iter().any(|o| o.name == name_part) {
                spec.opts.iter().find(|o| o.name == name_part).expect("exact")
            } else if matched.len() == 1 {
                matched[0]
            } else if matched.is_empty() {
                // argparse defers unrecognized-option reporting until after
                // parsing; the message shape is the same.
                let extras: Vec<String> = std::iter::once(arg.clone())
                    .chain(args[i + 1..].iter().cloned())
                    .collect();
                // Only truly-unknown trailing tokens belong in the message;
                // for these scripts the first unknown token is the report.
                let _ = extras;
                fail(spec, format!("unrecognized arguments: {}", arg));
            } else {
                let names: Vec<&str> = matched.iter().map(|o| o.name).collect();
                fail(
                    spec,
                    format!("ambiguous option: {} could match {}", name_part, names.join(", ")),
                );
            };
            if opt.is_flag {
                if inline_value.is_some() {
                    fail(spec, format!("argument {}: ignored explicit argument {:?}", opt.name, inline_value.unwrap()));
                }
                parsed.values.push((opt.name, None));
                seen.push(opt.name);
                i += 1;
            } else {
                let value = if let Some(v) = inline_value {
                    i += 1;
                    v
                } else if i + 1 < args.len() {
                    let v = args[i + 1].clone();
                    i += 2;
                    v
                } else {
                    fail(spec, format!("argument {}: expected one argument", opt.name));
                };
                if let Some(choices) = opt.choices {
                    if !choices.contains(&value.as_str()) {
                        let rendered: Vec<String> =
                            choices.iter().map(|c| format!("'{}'", c)).collect();
                        fail(
                            spec,
                            format!(
                                "argument {}: invalid choice: '{}' (choose from {})",
                                opt.name,
                                value,
                                rendered.join(", ")
                            ),
                        );
                    }
                }
                parsed.values.push((opt.name, Some(value)));
                seen.push(opt.name);
            }
            continue;
        }
        if !only_positional && arg.starts_with('-') && arg.len() > 1 && arg != "-" {
            fail(spec, format!("unrecognized arguments: {}", arg));
        }
        // positional
        match spec.positional {
            Some((_, _, _)) => {
                parsed.positional.push(arg.clone());
                i += 1;
            }
            None => {
                fail(spec, format!("unrecognized arguments: {}", arg));
            }
        }
    }

    // Defaults + required checks, in argparse's reporting order (definition
    // order for options, then the positional).
    let mut missing: Vec<String> = Vec::new();
    for opt in spec.opts {
        if !seen.contains(&opt.name) {
            if let Some(default) = opt.default {
                parsed.values.push((opt.name, Some(default.to_string())));
            } else if opt.required {
                missing.push(opt.name.to_string());
            }
        }
    }
    if let Some((name, required, plus)) = spec.positional {
        if required && parsed.positional.is_empty() {
            missing.push(name.to_string());
        }
        let _ = plus;
    }
    if !missing.is_empty() {
        fail(spec, format!("the following arguments are required: {}", missing.join(", ")));
    }
    parsed
}
