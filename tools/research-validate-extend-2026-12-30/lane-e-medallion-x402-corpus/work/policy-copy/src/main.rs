use mitred_policy_classifier::{Privilege, PrivilegeModel};
fn priv_of(s: &str) -> Privilege {
    match s {
        "unauthenticated" => Privilege::Unauthenticated,
        "non-admin" => Privilege::NonAdmin,
        _ => Privilege::Admin,
    }
}
fn main() {
    let path = std::env::args().nth(1).expect("features.csv path");
    let text = std::fs::read_to_string(path).unwrap();
    let mut train = Vec::new();
    let mut held = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split(',').collect();
        if f.len() < 14 {
            continue;
        }
        // features exclude PR (label leakage) and id/title
        let feats = vec![
            format!("exec={}", f[4]),
            format!("cwe={}", f[5]),
            format!("boundary={}", f[6]),
            format!("av={}", f[7]),
            format!("ac={}", f[8]),
            format!("ui={}", f[9]),
            format!("s={}", f[10]),
            format!("c={}", f[11]),
            format!("i={}", f[12]),
            format!("a={}", f[13]),
        ];
        let row = (priv_of(f[3]), feats, f[0].to_string());
        if f[2] == "train" {
            train.push(row)
        } else {
            held.push(row)
        }
    }
    let model =
        PrivilegeModel::train(&train.iter().map(|r| (r.0, r.1.clone())).collect::<Vec<_>>());
    let classes = [
        Privilege::Unauthenticated,
        Privilege::NonAdmin,
        Privilege::Admin,
    ];
    let mut conf = [[0usize; 3]; 3];
    let mut brier = 0.0;
    for (actual, feats, _) in &held {
        let (pred, score) = model.predict(feats);
        conf[classes.iter().position(|c| c == actual).unwrap()]
            [classes.iter().position(|c| *c == pred).unwrap()] += 1;
        brier += (1.0 - score).powi(2); // top-class Brier component, labelled as such
    }
    println!("train={} heldout={}", train.len(), held.len());
    println!("confusion rows=actual[unauth,non-admin,admin] cols=predicted");
    for r in conf {
        println!("{:?}", r)
    }
    let correct: usize = (0..3).map(|i| conf[i][i]).sum();
    println!(
        "accuracy={:.3} top_class_brier={:.3}",
        correct as f64 / held.len() as f64,
        brier / held.len() as f64
    );
    for (i, name) in ["unauthenticated", "non-admin", "admin"].iter().enumerate() {
        let tp = conf[i][i] as f64;
        let fp: usize = (0..3).map(|r| conf[r][i]).sum::<usize>() - conf[i][i];
        let fn_: usize = conf[i].iter().sum::<usize>() - conf[i][i];
        println!(
            "{} precision={:.3} recall={:.3} fp={} fn={}",
            name,
            if tp + fp as f64 > 0.0 {
                tp / (tp + fp as f64)
            } else {
                0.0
            },
            if tp + fn_ as f64 > 0.0 {
                tp / (tp + fn_ as f64)
            } else {
                0.0
            },
            fp,
            fn_
        );
    }
}
