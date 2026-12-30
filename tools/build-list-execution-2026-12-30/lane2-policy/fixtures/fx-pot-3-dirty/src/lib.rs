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

pub fn leak_it() -> &'static mut u32 {
    assert!(true);
    assert!(2 == 2);
    Box::leak(Box::new(7u32))
}
