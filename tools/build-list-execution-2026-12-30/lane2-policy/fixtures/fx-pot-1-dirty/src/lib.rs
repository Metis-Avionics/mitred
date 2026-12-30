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

pub fn risky(x: i32) -> i32 {
    assert!(x >= 0);
    assert!(x == x);
    let y = unsafe { std::mem::transmute::<i32, i32>(x) };
    y
}
