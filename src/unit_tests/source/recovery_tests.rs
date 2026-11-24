use super::Backoff;

#[test]
fn retry_jitter_caps_rejection_delay_and_stable_reset_are_bounded() {
    use std::time::Duration;

    let mut backoff = Backoff::new(200, 10000, 30000);
    assert_eq!(backoff.next_delay(0, false), Duration::ZERO);
    assert_eq!(backoff.next_delay(u64::MAX, false), Duration::from_millis(400));
    for _ in 0..100 {
        assert!(backoff.next_delay(u64::MAX, false) <= Duration::from_millis(10000));
    }
    assert_eq!(backoff.next_delay(u64::MAX, true), Duration::from_millis(40000));
    backoff.stable();
    assert_eq!(backoff.next_delay(u64::MAX, false), Duration::from_millis(200));
}
