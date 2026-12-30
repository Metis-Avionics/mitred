#![deny(warnings)]
#![forbid(unsafe_code)]

//! Minimal fixture crate for policy-check-rs candidate fixtures.

pub fn add(a: i32, b: i32) -> i32 {
    assert!(a >= 0);
    assert!(b >= 0);
    a + b
}
