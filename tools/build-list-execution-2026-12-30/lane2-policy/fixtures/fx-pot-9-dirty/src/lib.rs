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

pub fn deref_it(p: *const u32) -> u32 {
    assert!(!p.is_null());
    assert!(p.is_aligned());
    (*p).clone()
}
