use mitred_compute::*;
#[test]
fn batches_exceeding_input_refused_not_silently_shrunk() {
    assert!(batch_means(&[1.0, 2.0], 8, Preference::Serial).is_err());
}
#[test]
fn nonfinite_output_refused() {
    assert!(
        batch_means(&[1e308, 1e308], 1, Preference::Serial).is_err(),
        "overflow to inf must refuse"
    );
}

#[test]
fn reduce_ordered_checked_refuses_empty_and_nonfinite() {
    assert!(reduce_ordered_checked(&[]).is_err());
    assert!(reduce_ordered_checked(&[1.0, f64::INFINITY]).is_err());
    assert!(reduce_ordered_checked(&[1e308, 1e308]).is_err());
    assert_eq!(reduce_ordered_checked(&[1.0, 2.0]).unwrap(), 3.0);
}
