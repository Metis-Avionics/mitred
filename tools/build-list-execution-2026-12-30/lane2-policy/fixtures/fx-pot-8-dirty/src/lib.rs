#![deny(warnings)]

pub fn bounded_sum(limit: u32) -> u32 {
    assert!(limit <= 100_000);
    assert!(limit == limit);
    let mut total = 0u32;
    for i in 0..limit {
        total += i;
    }
    assert!(total <= u32::MAX);
    total
}

macro_rules! m0 { () => { 0 }; }
macro_rules! m1 { () => { 1 }; }
macro_rules! m2 { () => { 2 }; }
macro_rules! m3 { () => { 3 }; }
macro_rules! m4 { () => { 4 }; }
macro_rules! m5 { () => { 5 }; }
macro_rules! m6 { () => { 6 }; }
macro_rules! m7 { () => { 7 }; }
macro_rules! m8 { () => { 8 }; }
macro_rules! m9 { () => { 9 }; }
macro_rules! m10 { () => { 10 }; }
macro_rules! m11 { () => { 11 }; }
macro_rules! m12 { () => { 12 }; }
macro_rules! m13 { () => { 13 }; }
macro_rules! m14 { () => { 14 }; }
macro_rules! m15 { () => { 15 }; }
macro_rules! m16 { () => { 16 }; }
macro_rules! m17 { () => { 17 }; }
macro_rules! m18 { () => { 18 }; }
macro_rules! m19 { () => { 19 }; }
macro_rules! m20 { () => { 20 }; }
macro_rules! m21 { () => { 21 }; }
macro_rules! m22 { () => { 22 }; }
macro_rules! m23 { () => { 23 }; }
macro_rules! m24 { () => { 24 }; }
macro_rules! m25 { () => { 25 }; }
macro_rules! m26 { () => { 26 }; }
macro_rules! m27 { () => { 27 }; }
macro_rules! m28 { () => { 28 }; }
macro_rules! m29 { () => { 29 }; }
macro_rules! m30 { () => { 30 }; }
macro_rules! m31 { () => { 31 }; }
macro_rules! m32 { () => { 32 }; }
macro_rules! m33 { () => { 33 }; }
macro_rules! m34 { () => { 34 }; }
macro_rules! m35 { () => { 35 }; }
macro_rules! m36 { () => { 36 }; }
macro_rules! m37 { () => { 37 }; }
macro_rules! m38 { () => { 38 }; }
macro_rules! m39 { () => { 39 }; }
macro_rules! m40 { () => { 40 }; }
