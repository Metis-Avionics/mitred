//! Hard-constraint solving — the OR-Tools CP-SAT lineage, natively.
//!
//! Ported scope: `ConstraintSolver` (`fastapi_xgboost_optimizer/app/
//! optimization/constraint_solver.py`) modelled one integer `IntVar`
//! per named variable with bounds, added **string-parsed hard
//! constraints** of the shape `<var> >= <int>` / `<var> <= <int>` /
//! `<var> == <int>` (one variable each — anything else was logged and
//! skipped), solved with CP-SAT, and carried a `_fallback_constraint_
//! check` bounds-only path when OR-Tools was unavailable.
//!
//! Porting choice (recorded deviation, crate README + survey): the
//! supported constraint language is solvable **in closed form** — each
//! constraint intersects its variable's domain, so the solver is exact
//! bound intersection plus a deterministic witness assignment (`lo` of
//! each tightened domain). An OR-Tools CP-SAT run on this grammar
//! decides exactly the same feasibility set; the old fallback already
//! treated the problem that way. The result keeps the old report
//! shape: `feasible`, `solution`, per-variable tightened bounds, and
//! the violations list the old code logged and skipped — typed here,
//! never silent.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Comparison operator of a hard constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    /// `<=` — variable must not exceed the constant.
    Le,
    /// `>=` — variable must reach at least the constant.
    Ge,
    /// `==` — variable pinned to the constant.
    Eq,
}

/// One hard constraint: `<name> <op> <rhs>` in the old string grammar,
/// already parsed into fields (parsing stays at the trust boundary, in
/// the interchange loader).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardConstraint {
    /// Variable name — the old model's `var_name`.
    pub variable: String,
    /// Comparison.
    pub op: Op,
    /// Integer right-hand side (old grammar had integers only).
    pub rhs: i64,
}

/// An integer domain `[lo, hi]` for one variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain {
    pub lo: i64,
    pub hi: i64,
}

/// The solve result — the old result dict, typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstraintResult {
    /// True when a witness assignment exists.
    pub feasible: bool,
    /// Witness assignment: the deterministic `lo` of each tightened
    /// domain. Empty when infeasible.
    pub solution: BTreeMap<String, i64>,
    /// Each variable's domain after all constraints intersect it —
    /// the solver's real output beyond feasibility.
    pub tightened: BTreeMap<String, Domain>,
    /// Named constraints that could not be satisfied even alone —
    /// the old code logged and skipped these; this port records them.
    pub violations: Vec<String>,
}

/// Solve the constraint set: exact domain intersection per variable
/// plus a deterministic witness. Never panics; malformed constraints
/// (no matching variable) land in `violations`.
#[must_use]
pub fn solve_constraints(
    domains: &BTreeMap<String, Domain>,
    hard: &[HardConstraint],
) -> ConstraintResult {
    let mut tightened: BTreeMap<String, Domain> = domains.clone();
    let mut violations: Vec<String> = Vec::new();
    for c in hard {
        let Some(domain) = tightened.get(&c.variable).copied() else {
            violations.push(format!("constraint on unknown variable {}", c.variable));
            continue;
        };
        let next = apply(domain, c);
        tightened.insert(c.variable.clone(), next);
    }
    let mut feasible = true;
    let mut solution = BTreeMap::new();
    for (name, domain) in &tightened {
        if domain.lo > domain.hi {
            feasible = false;
            solution.clear();
            violations.push(format!("variable {name} has an empty domain"));
        }
    }
    if feasible {
        for (name, domain) in &tightened {
            assert!(domain.lo <= domain.hi, "feasible domains are non-empty");
            solution.insert(name.clone(), domain.lo);
        }
    }
    assert!(
        solution.len() == tightened.len() || solution.is_empty(),
        "witness covers every variable, or none while infeasible"
    );
    ConstraintResult {
        feasible,
        solution,
        tightened,
        violations,
    }
}

/// Intersect one domain with one constraint.
fn apply(domain: Domain, c: &HardConstraint) -> Domain {
    let mut out = domain;
    match c.op {
        Op::Le => {
            out.hi = out.hi.min(c.rhs);
        }
        Op::Ge => {
            out.lo = out.lo.max(c.rhs);
        }
        Op::Eq => {
            out.lo = out.lo.max(c.rhs);
            out.hi = out.hi.min(c.rhs);
        }
    }
    // Tightening is monotone: the domain only ever shrinks.
    assert!(
        out.lo >= domain.lo && out.hi <= domain.hi,
        "monotone tightening"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domains(pairs: &[(&str, i64, i64)]) -> BTreeMap<String, Domain> {
        let mut m = BTreeMap::new();
        for (name, lo, hi) in pairs {
            m.insert(name.to_string(), Domain { lo: *lo, hi: *hi });
        }
        m
    }

    #[test]
    fn feasible_ranges_keep_the_low_witness() {
        let mut d = domains(&[("x", 0, 1000)]);
        d.insert("y".into(), Domain { lo: 0, hi: 1000 });
        let hard = vec![
            HardConstraint {
                variable: "x".into(),
                op: Op::Ge,
                rhs: 100,
            },
            HardConstraint {
                variable: "y".into(),
                op: Op::Le,
                rhs: 900,
            },
        ];
        let res = solve_constraints(&d, &hard);
        assert!(res.feasible);
        assert_eq!(res.solution["x"], 100);
        assert_eq!(res.solution["y"], 0);
        assert_eq!(res.tightened["x"], Domain { lo: 100, hi: 1000 });
        assert_eq!(res.tightened["y"], Domain { lo: 0, hi: 900 });
        assert!(res.violations.is_empty());
    }

    #[test]
    fn contradiction_is_infeasible_not_a_panic() {
        let d = domains(&[("x", 0, 10)]);
        let hard = vec![
            HardConstraint {
                variable: "x".into(),
                op: Op::Ge,
                rhs: 50,
            },
            HardConstraint {
                variable: "x".into(),
                op: Op::Le,
                rhs: 20,
            },
        ];
        let res = solve_constraints(&d, &hard);
        assert!(!res.feasible);
        assert!(res.solution.is_empty());
        assert_eq!(res.violations.len(), 1);
    }

    #[test]
    fn eq_pins_the_domain() {
        let d = domains(&[("x", 0, 10)]);
        let hard = vec![HardConstraint {
            variable: "x".into(),
            op: Op::Eq,
            rhs: 7,
        }];
        let res = solve_constraints(&d, &hard);
        assert!(res.feasible);
        assert_eq!(res.solution["x"], 7);
        assert_eq!(res.tightened["x"], Domain { lo: 7, hi: 7 });
    }

    #[test]
    fn unknown_variables_are_recorded_not_dropped() {
        let d = domains(&[("x", 0, 10)]);
        let hard = vec![HardConstraint {
            variable: "nope".into(),
            op: Op::Ge,
            rhs: 1,
        }];
        let res = solve_constraints(&d, &hard);
        assert!(res.feasible, "the old code's logged-and-skipped case");
        assert_eq!(res.violations.len(), 1);
    }

    #[test]
    fn empty_constraint_set_is_trivially_feasible() {
        let d = domains(&[("x", 0, 10)]);
        let res = solve_constraints(&d, &[]);
        assert!(res.feasible);
        assert_eq!(res.solution["x"], 0);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    prop_compose! {
        fn case_strategy()(
            lo in -50i64..50i64,
            span in 0i64..50i64,
            le in -10i64..110i64,
            ge in -10i64..110i64,
        ) -> (Domain, i64, i64) {
            (Domain { lo, hi: lo + span }, le, ge)
        }
    }

    proptest! {
        /// The closed-form intersection equals brute-force search:
        /// for every x in the original domain, feasibility agrees with
        /// the solved result (bounded walk: the domain span ≤ 50).
        #[test]
        fn intersection_is_exact_bruteforce_equivalent(
            case in case_strategy(),
        ) {
            let (domain, le, ge) = case;
            let mut d = BTreeMap::new();
            d.insert("x".to_string(), domain);
            let hard = vec![
                HardConstraint { variable: "x".into(), op: Op::Le, rhs: le },
                HardConstraint { variable: "x".into(), op: Op::Ge, rhs: ge },
            ];
            let res = solve_constraints(&d, &hard);
            let mut found = false;
            let mut x = domain.lo;
            while x <= domain.hi {
                if ge <= x && x <= le {
                    found = true;
                }
                x += 1;
            }
            prop_assert_eq!(res.feasible, found);
            if res.feasible {
                let x_w = res.solution["x"];
                prop_assert!(x_w >= ge);
                prop_assert!(x_w <= le);
                prop_assert!(x_w >= domain.lo && x_w <= domain.hi);
            } else {
                prop_assert!(!res.violations.is_empty());
            }
            if found {
                prop_assert!(res.feasible);
            }
        }

        /// A never-infeasible-by-construction case: the domain is
        /// derived to contain the constraint window, so the witness
        /// must exist and satisfy every constraint (no rejects needed).
        #[test]
        fn witness_satisfies_all_constraints(
            ge in 0i64..40i64,
            off in 0i64..30i64,
            below in 0i64..20i64,
            above in 1i64..20i64,
        ) {
            let le = ge + off;
            let lo = ge - below;
            let hi = le + above;
            prop_assert!(lo <= hi);
            let mut d = BTreeMap::new();
            d.insert("x".to_string(), Domain { lo, hi });
            let hard = vec![
                HardConstraint { variable: "x".into(), op: Op::Le, rhs: le },
                HardConstraint { variable: "x".into(), op: Op::Ge, rhs: ge },
            ];
            let res = solve_constraints(&d, &hard);
            prop_assert!(res.feasible, "constructed domain contains the window");
            let x = res.solution["x"];
            prop_assert!(x <= le);
            prop_assert!(x >= ge);
            prop_assert!(x >= lo && x <= hi);
        }
    }
}
