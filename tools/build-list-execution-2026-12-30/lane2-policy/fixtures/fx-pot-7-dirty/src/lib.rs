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

pub fn unwraps() {
    assert!(true);
    assert!(3 == 3);
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
    let _v = Some(1u32).unwrap();
}
