//! Optimal assignment — Hungarian / Jonker-Volgenant style, O(n³).
//!
//! Ported scope: the old matchgorithm platform matched people to
//! positions, but no matching-solver source exists in the surveyed
//! repos (OR-Tools CP-SAT was used only for single-variable hard
//! constraints; see docs/survey/reference-survey.md). This module
//! implements the classical shortest-augmenting-path assignment
//! algorithm (the O(n³) JV formulation with dual potentials, the same
//! algorithm OR-Tools' `LinearSumAssignment` wraps) natively:
//!
//! - square cost matrices solve directly;
//! - rectangular matrices are padded to square with zero-cost dummies
//!   (dummy rows when rows ≤ columns, dummy columns when rows >
//!   columns) and the dummy pairs dropped — optimal for covering
//!   `min(rows, cols)` sides;
//! - the result is a minimum-total-cost injective mapping; ties may be
//!   resolved differently than a brute force, but the TOTAL cost is
//!   optimal (that is what the proptest checks).
//!
//! Costs must be finite f64; the dual potentials keep the standard
//! `INF` sentinel internally, and every loop is bounded by the matrix
//! size.

use mitred_core::MitredError;
use serde::{Deserialize, Serialize};

/// Hard cap on matrix size — bounded-loop/allocation discipline.
/// Consciously re-pinned at the MITRED-GRADUATION wave: the pinned
/// 20.1 ATT&CK corpus carries 867 techniques, so the full-bundle
/// report's surface assignment pads to an 867² solve. 1024 holds the
/// real corpus with headroom; the discipline (bounded loops, bounded
/// allocation) is the constant's point, not the old 512.
pub const MAX_SIZE: usize = 1024;

/// The assignment result: injective `(row, col)` pairs and the optimal
/// total cost.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assignment {
    /// One pair per assigned row (pairs are column-injective).
    pub pairs: Vec<(usize, usize)>,
    /// The optimal total cost (sum of the paired costs).
    pub total: f64,
}

/// Solve the optimal-assignment problem on a cost matrix.
/// Fails closed on empty input, ragged rows, non-finite costs, or
/// matrices larger than [`MAX_SIZE`].
pub fn solve(cost: &[Vec<f64>]) -> Result<Assignment, MitredError> {
    validate_matrix(cost)?;
    let rows = cost.len();
    let cols = cost[0].len();
    assert!(rows <= MAX_SIZE && cols <= MAX_SIZE, "validated size cap");
    if rows <= cols {
        // Pad rows up to `cols` with all-zero dummy rows; every real
        // row still gets a distinct (optimal) column.
        let mut square = cost.to_vec();
        while square.len() < cols {
            square.push(vec![0.0_f64; cols]);
        }
        let asg = hungarian(&square)?;
        Ok(keep_real_rows(&asg, rows))
    } else {
        // More rows than columns: pad with zero-cost dummy COLUMNS
        // (the added trailing entries per row), then drop the rows
        // that land on dummies. The square optimum equals the
        // rectangular optimum: dummy assignments cost 0, so any
        // rectangular solution extends, and the restriction of a
        // square solution is always the same-cost rectangular one.
        assert!(rows >= 1 && rows >= cols, "rows-heavy branch precondition");
        let mut square = cost.to_vec();
        for row in square.iter_mut() {
            row.resize(rows, 0.0);
            assert_eq!(row.len(), rows, "padded to a square matrix");
        }
        let asg = hungarian(&square)?;
        let mut pairs = Vec::with_capacity(cols);
        for (row, col) in &asg.pairs {
            if *col < cols {
                assert!(*row < rows, "real pair keeps a real row");
                pairs.push((*row, *col));
            }
        }
        assert_eq!(pairs.len(), cols, "every real column keeps exactly one row");
        Ok(Assignment {
            total: asg.total,
            pairs,
        })
    }
}

/// Validation for a rectangular finite cost matrix.
fn validate_matrix(cost: &[Vec<f64>]) -> Result<(), MitredError> {
    if cost.is_empty() {
        return Err(MitredError::InvalidInput(
            "assignment: empty cost matrix".to_string(),
        ));
    }
    let cols = cost[0].len();
    if cols == 0 {
        return Err(MitredError::InvalidInput(
            "assignment: zero-column cost matrix".to_string(),
        ));
    }
    if cost.len() > MAX_SIZE || cols > MAX_SIZE {
        return Err(MitredError::InvalidInput(format!(
            "assignment: matrix size exceeds the {MAX_SIZE} cap"
        )));
    }
    for row in cost {
        if row.len() != cols {
            return Err(MitredError::InvalidInput(
                "assignment: ragged cost matrix".to_string(),
            ));
        }
        for v in row {
            if !v.is_finite() {
                return Err(MitredError::InvalidInput(
                    "assignment: non-finite cost".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Drop the padded dummy pairs; keeps the recorded optimal total.
fn keep_real_rows(asg: &Assignment, rows: usize) -> Assignment {
    let mut pairs = Vec::with_capacity(rows);
    for (row, col) in &asg.pairs {
        if *row < rows {
            assert!(*col < MAX_SIZE + 1, "real pair keeps a real column");
            pairs.push((*row, *col));
        }
    }
    assert_eq!(pairs.len(), rows, "every real row keeps exactly one pair");
    Assignment {
        total: asg.total,
        pairs,
    }
}

/// The O(n³) shortest-augmenting-path Hungarian on a SQUARE matrix.
/// Potentials `u`/`v` maintain row/column duals; `p[j]` is the row
/// matched to column `j`; `way[j]` the predecessor column. Every loop
/// is bounded by `n` (each augmentation marks one more column used).
fn hungarian(square: &[Vec<f64>]) -> Result<Assignment, MitredError> {
    let n = square.len();
    assert!(n >= 1, "validated non-empty square matrix");
    // 1-indexed arrays, the classic formulation.
    let mut u = vec![0.0_f64; n + 1];
    let mut v = vec![0.0_f64; n + 1];
    let mut p = vec![0usize; n + 1]; // p[j] = matched row for column j
    let mut way = vec![0usize; n + 1];
    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0usize;
        let mut minv = vec![f64::INFINITY; n + 1];
        let mut used = vec![false; n + 1];
        loop {
            used[j0] = true;
            assert!(p[j0] >= 1, "active frontier holds a real row");
            let i0 = p[j0];
            assert!(i0 <= n, "row index inside the matrix");
            let mut delta = f64::INFINITY;
            let mut j1 = 0usize;
            for j in 1..=n {
                if used[j] {
                    continue;
                }
                let cur = square[i0 - 1][j - 1] - u[i0] - v[j];
                assert!(cur.is_finite(), "reduced cost stays finite");
                if cur < minv[j] {
                    minv[j] = cur;
                    way[j] = j0;
                }
                if minv[j] < delta {
                    delta = minv[j];
                    j1 = j;
                }
            }
            assert!(delta.is_finite(), "a used frontier always finds a column");
            for j in 0..=n {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break; // free column found — augment
            }
        }
        // Rotate the augmenting path: bounded by n steps (each step
        // walks `way` towards column 0, which has no predecessor loop
        // by construction).
        let mut guard = 0usize;
        while j0 != 0 {
            guard += 1;
            assert!(guard <= n + 1, "augmenting path cannot exceed n steps");
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
        }
    }
    let mut pairs = Vec::with_capacity(n);
    let mut total = 0.0_f64;
    for j in 1..=n {
        let row = p[j];
        assert!(row >= 1 && row <= n, "final matching pairs a real row");
        pairs.push((row - 1, j - 1));
        total += square[row - 1][j - 1];
        assert!(total.is_finite(), "recorded total stays finite");
    }
    assert_eq!(pairs.len(), n, "square matrix assigns every row");
    Ok(Assignment { pairs, total })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_by_two_picks_the_cheaper_diagonal() {
        let cost = vec![vec![1.0, 3.0], vec![2.0, 4.0]];
        let asg = solve(&cost).expect("solves");
        assert_eq!(asg.pairs, vec![(0, 0), (1, 1)]);
        assert_eq!(asg.total, 5.0);
    }

    #[test]
    fn swaps_when_the_swap_is_cheaper() {
        let cost = vec![vec![10.0, 1.0], vec![1.0, 10.0]];
        let asg = solve(&cost).expect("solves");
        let mut sorted = asg.pairs.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            vec![(0, 1), (1, 0)],
            "column-order pairs sort to row order"
        );
        assert_eq!(asg.total, 2.0);
    }

    #[test]
    fn rectangular_rows_leaner_than_columns() {
        let cost = vec![vec![7.0, 2.0, 9.0, 4.0], vec![3.0, 8.0, 5.0, 6.0]];
        let asg = solve(&cost).expect("solves");
        assert_eq!(asg.pairs.len(), 2);
        assert_eq!(asg.total, 5.0); // row0→col1 (2) + row1→col0 (3)
    }

    #[test]
    fn rectangular_columns_leaner_than_rows_pads_dummy_columns() {
        let cost = vec![vec![1.0, 9.0], vec![9.0, 1.0], vec![2.0, 2.0]];
        let asg = solve(&cost).expect("solves");
        assert_eq!(asg.pairs.len(), 2);
        // The solver may pick ANY two rows; rows 0 and 1 give
        // 1 + 1 = 2, the true optimum (row0→col0 + row1→col1).
        assert_eq!(asg.total, 2.0);
    }

    #[test]
    fn fails_closed_on_bad_matrices() {
        assert!(solve(&[]).is_err());
        assert!(solve(&[vec![]]).is_err());
        assert!(solve(&[vec![1.0], vec![1.0, 2.0]]).is_err());
        assert!(solve(&[vec![f64::NAN, 1.0], vec![1.0, 1.0]]).is_err());
        assert!(solve(&[vec![f64::INFINITY, 1.0], vec![1.0, 1.0]]).is_err());
    }

    #[test]
    fn single_cell_and_identity() {
        let one = solve(&[vec![4.5]]).expect("solves");
        assert_eq!(one.pairs, vec![(0, 0)]);
        assert_eq!(one.total, 4.5);
        let cost = vec![
            vec![0.0, 1.0, 2.0],
            vec![1.0, 0.0, 9.0],
            vec![2.0, 9.0, 0.0],
        ];
        let identity = solve(&cost).expect("solves");
        assert_eq!(identity.total, 0.0);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    /// Unexpected runtime errors in a valid-strategy input must FAIL
    /// the case, not silently shrink (proptest 1.12 removed
    /// `prop_unwrap`; this explicit mapping keeps that discipline).
    fn as_fail<T>(r: Result<T, MitredError>) -> Result<T, TestCaseError> {
        r.map_err(|e| TestCaseError::fail(format!("unexpected error: {e}")))
    }

    fn matrix_strategy(max_n: usize) -> impl proptest::strategy::Strategy<Value = Vec<Vec<f64>>> {
        (
            1usize..=max_n,
            1usize..=max_n,
            proptest::collection::vec(-10.0_f64..10.0, max_n * max_n),
        )
            .prop_map(|(n, m, cells)| {
                let mut k = 0usize;
                (0..n)
                    .map(|_| {
                        (0..m)
                            .map(|_| {
                                let v = cells[k % cells.len()];
                                k += 1;
                                v
                            })
                            .collect::<Vec<f64>>()
                    })
                    .collect()
            })
    }

    /// Brute-force optimum: transpose when rows > cols so every row
    /// of the (possibly transposed) matrix picks an injective column —
    /// the same optimum the JV solver records.
    fn brute_force_min(cost: &[Vec<f64>]) -> f64 {
        let rows = cost.len();
        let cols = cost[0].len();
        let m: Vec<Vec<f64>> = if rows > cols {
            (0..cols)
                .map(|j| (0..rows).map(|i| cost[i][j]).collect())
                .collect()
        } else {
            cost.to_vec()
        };
        let k = m.len();
        let cols_m = m[0].len();
        let mut chosen = vec![usize::MAX; k];
        let mut used = vec![false; cols_m];
        let mut best = f64::INFINITY;
        walk(&m, 0, &mut chosen, &mut used, &mut best);
        best
    }

    /// Bounded depth-first walk over injective column choices.
    fn walk(m: &[Vec<f64>], i: usize, chosen: &mut [usize], used: &mut [bool], best: &mut f64) {
        let cols_m = m[0].len();
        if i == m.len() {
            let mut total = 0.0_f64;
            for (r, c) in chosen.iter().enumerate() {
                assert!(*c < cols_m, "walk visited a real column");
                total += m[r][*c];
            }
            if total < *best {
                *best = total;
            }
            return;
        }
        for c in 0..cols_m {
            if used[c] {
                continue;
            }
            used[c] = true;
            chosen[i] = c;
            walk(m, i + 1, chosen, used, best);
            used[c] = false;
        }
    }

    proptest! {
        /// The JV result matches the brute-force optimum (total cost).
        #[test]
        fn optimal_total_matches_brute_force(cost in matrix_strategy(4)) {
            prop_assume!(!cost.is_empty());
            let asg = as_fail(solve(&cost))?;
            prop_assert!((asg.total - brute_force_min(&cost)).abs() < 1e-9);
        }

        /// The produced pairs are injective on both sides.
        #[test]
        fn pairs_are_injective(cost in matrix_strategy(5)) {
            prop_assume!(!cost.is_empty());
            let asg = as_fail(solve(&cost))?;
            let mut seen_rows = vec![false; cost.len()];
            let mut seen_cols = vec![false; cost[0].len()];
            for (r, c) in &asg.pairs {
                prop_assert!(!seen_rows[*r]);
                prop_assert!(!seen_cols[*c]);
                seen_rows[*r] = true;
                seen_cols[*c] = true;
            }
        }
    }
}
