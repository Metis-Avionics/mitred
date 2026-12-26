//! Leo's worked scenario (2026-12-18): payment processor, policy
//! engine failed half-open, bank confirms the transaction never went
//! through. Prints the board page (markdown) for the one-month
//! question. All inputs illustrative and UNCALIBRATED — a fixture,
//! not a client. Run: `cargo run --example payment_processor_scenario`.

use mitred_board::{
    BoardInputs, CalibratedF64, Currency, Date, FindingStatus, build_board_section,
    temporary_impact_from_cutover,
};

fn uncal(value: f64) -> CalibratedF64 {
    CalibratedF64::uncalibrated(
        value,
        "illustrative scenario input, not fitted to loss data",
    )
    .expect("uncalibrated input")
}

fn main() {
    let exposure = uncal(1_000_000.0);
    let eta = temporary_impact_from_cutover(&uncal(400_000.0), &exposure).expect("eta");
    let inputs = BoardInputs {
        exposure_id: "payment-processor-half-open".to_string(),
        title: "Payment processor policy engine failed half-open: payment shown as not received"
            .to_string(),
        status: FindingStatus::Candidate,
        currency: Currency::Eur,
        start_date: Date::parse("2026-12-18").expect("date"),
        horizon_days: 30,
        deadline: None,
        exposure,
        hazard_per_day: uncal(0.001),
        volatility_per_sqrt_day: uncal(0.03),
        risk_aversion: uncal(2.0),
        temporary_impact_eta: eta,
        permanent_impact_gamma: uncal(1e-7),
        delay_threshold: uncal(10_000.0),
        consequence_notes: vec![
            "The failure is half-open: enforcement was degraded and state is \
             inconsistent — neither [[fail-closed]] (refusing what cannot be proven \
             safe) nor cleanly open. Half-open is the boundary failure the \
             [[fail-closed]] ruling exists to prevent: the system kept answering \
             while no longer able to prove its answers."
                .to_string(),
            "Reconciliation inconsistency compounds daily: processor records show \
             payments not received that the bank confirms never went through, so \
             ledgers disagree and every day adds records that must be untangled \
             by hand before they can be trusted."
                .to_string(),
            "Replay and double-processing risk: a payment whose true state is \
             unknown may be retried by the customer or re-submitted by automation; \
             if the original later settles, the customer is charged twice and the \
             refund path itself becomes an [[attack-surface]] dispute."
                .to_string(),
            "Regulatory exposure is PCI DSS / NIS2-class: a payment path that \
             cannot prove its own state invites findings on integrity, logging and \
             incident handling. This page prices none of that in money and states \
             no regulatory deadline — any clock must be supplied with its basis."
                .to_string(),
            "Customer trust: 'payment not received' for money the bank says never \
             moved is the visible symptom; a month of it converts a defect into a \
             reputation, and support contacts become evidence in any later dispute."
                .to_string(),
        ],
    };
    let section = build_board_section(&inputs).expect("board section");
    println!("{}", section.to_markdown());
}
