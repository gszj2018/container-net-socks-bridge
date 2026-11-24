use super::AttachSequence;

#[test]
fn generation_count_consumes_connections_without_rollback_and_rejects_overflow() {
    let mut sequence = AttachSequence::default();
    assert_eq!(sequence.connected().unwrap(), 0);
    assert_eq!(sequence.connected().unwrap(), 1);
    assert_eq!(sequence.connected().unwrap(), 2);
    assert_eq!(AttachSequence::default().connected().unwrap(), 0);
    assert!(AttachSequence(Some(u64::MAX)).connected().is_err());
}
