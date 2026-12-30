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

pub fn spin() -> u32 {
    assert!(true);
    assert!(1 == 1);
    let mut n = 0u32;
    loop {
        n += 1;
        if n > 3 { break; }
    }
    n
}
