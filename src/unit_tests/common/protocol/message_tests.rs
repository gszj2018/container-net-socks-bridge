use super::{AttachTun, ErrorMessage, Hello, Message};
use crate::unit_test_kit::support::{offer, offered_policy};

#[test]
fn semantic_validation_rejects_invalid_metadata() {
    let invalid = Message::Hello(Hello {
        session_name: "unnamed".into(),
        attach_seq: 0,
        interface: "lo".into(),
        mtu: 1500,
        ipv4_cidr: "198.18.0.1/32".into(),
    });
    assert!(invalid.validate().is_err());
    let invalid = Message::AttachTun(AttachTun {
        interface: "bad/name".into(),
    });
    assert!(invalid.validate().is_err());
}

#[test]
fn interface_tokens_and_error_strings_are_bounded() {
    for length in [1024, 1025] {
        let error = Message::Error(ErrorMessage {
            code: "ERROR".into(),
            message: "x".repeat(length),
        });
        assert_eq!(error.validate().is_ok(), length <= 1024);
    }
    for length in [0, 64, 65] {
        let error = Message::Error(ErrorMessage {
            code: "x".repeat(length),
            message: "error".into(),
        });
        assert_eq!(error.validate().is_ok(), (1..=64).contains(&length));
    }
    for token in [String::new(), "x".repeat(255), "x".repeat(256), "bad\0token".into()] {
        let valid = token.len() == 255;
        assert_eq!(Message::Offer(offer(token)).validate().is_ok(), valid);
    }
}

#[test]
fn offer_slot_cannot_wrap_to_a_valid_slot_during_stateless_validation() {
    let mut offer = offered_policy();
    offer.mapdns.slot = 17;
    assert!(offer.validate().is_err());
}
