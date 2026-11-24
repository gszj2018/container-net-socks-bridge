use super::PanicWatchdog;

#[test]
fn panic_watchdog_shares_counts_and_triggers_at_the_threshold() {
    let watchdog = PanicWatchdog::new(3);
    let observer = watchdog.clone();
    assert_eq!(watchdog.record_panic(), (1, false));
    assert_eq!(observer.record_panic(), (2, false));
    assert_eq!(watchdog.record_panic(), (3, true));
    assert_eq!(observer.record_panic(), (4, true));
    assert_eq!(PanicWatchdog::new(1).record_panic(), (1, true));
}

#[test]
fn panic_watchdog_counts_concurrent_failures_without_lost_updates() {
    let watchdog = PanicWatchdog::new(17);
    let mut counts = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let watchdog = watchdog.clone();
                scope.spawn(move || (0..8).map(|_| watchdog.record_panic()).collect::<Vec<_>>())
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    counts.sort_unstable();
    assert_eq!(counts, (1..=32).map(|count| (count, count >= 17)).collect::<Vec<_>>());
}
