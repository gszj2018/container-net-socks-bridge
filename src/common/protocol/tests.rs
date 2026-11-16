use super::codec::{CodecError, MAX_PACKET_SIZE, decode, encode};
use crate::common::protocol::message::{
    AttachTun, ErrorMessage, Hello, MapDnsOffer, Message, Offer, SessionKey, SessionMessage,
};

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
    let invalid = Message::Ping(SessionMessage {
        session: SessionKey {
            sink_epoch: [0; 16],
            session_id: 0,
        },
    });
    assert!(invalid.validate().is_err());
}

#[test]
fn session_payloads_and_error_strings_are_bounded() {
    let session = SessionKey {
        sink_epoch: [1; 16],
        session_id: 1,
    };
    for length in [1024, 1025] {
        let error = Message::Error(ErrorMessage {
            session: Some(session.clone()),
            code: "ERROR".into(),
            message: "x".repeat(length),
        });
        assert_eq!(error.validate().is_ok(), length <= 1024);
    }
    for length in [0, 64, 65] {
        let error = Message::Error(ErrorMessage {
            session: None,
            code: "x".repeat(length),
            message: "error".into(),
        });
        assert_eq!(error.validate().is_ok(), (1..=64).contains(&length));
    }
    for token in [String::new(), "x".repeat(255), "x".repeat(256), "bad\0token".into()] {
        let valid = token.len() == 255;
        let attach = Message::AttachTun(AttachTun {
            session: session.clone(),
            interface: "tun0".into(),
            ifindex: 2,
            token,
        });
        assert_eq!(attach.validate().is_ok(), valid);
    }
}

fn hello() -> Message {
    Message::Hello(Hello {
        session_name: "unnamed".into(),
        attach_seq: u64::MAX,
        interface: "tun0".into(),
        mtu: 1500,
        ipv4_cidr: "198.18.0.1/32".into(),
    })
}

#[test]
fn hello_names_round_trip_and_enforce_byte_and_character_limits() {
    for (name, valid) in [
        ("a".into(), true),
        ("x".repeat(128), true),
        ("x".repeat(129), false),
        ("é".repeat(64), true),
        ("é".repeat(65), false),
        (" service 容器 A ".into(), true),
        (String::new(), false),
        (" \u{2003} ".into(), false),
        ("line\nbreak".into(), false),
        ("tab\tname".into(), false),
        ("nul\0name".into(), false),
        ("delete\u{7f}".into(), false),
        ("control\u{85}".into(), false),
    ] {
        let Message::Hello(mut value) = hello() else {
            unreachable!()
        };
        value.session_name = name;
        let message = Message::Hello(value);
        let decoded = decode(&encode(&message).unwrap()).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(decoded.validate().is_ok(), valid, "{decoded:?}");
    }
}

#[test]
fn packets_round_trip_and_declare_descriptor_requirements() {
    let message = hello();
    assert_eq!(decode(&encode(&message).unwrap()).unwrap(), message);
    assert_eq!(message.expected_fds(), 0);
    let attach = Message::AttachTun(AttachTun {
        session: SessionKey {
            sink_epoch: [5; 16],
            session_id: 1,
        },
        interface: "tun0".into(),
        ifindex: 2,
        token: "test".into(),
    });
    assert_eq!(decode(&encode(&attach).unwrap()).unwrap(), attach);
    assert_eq!(attach.expected_fds(), 1);
}

#[test]
fn all_message_variants_round_trip() {
    let session = SessionKey {
        sink_epoch: [3; 16],
        session_id: 7,
    };
    let identity = SessionMessage {
        session: session.clone(),
    };
    let messages = [
        Message::Offer(Offer {
            session,
            mapdns: MapDnsOffer {
                address: "198.18.0.2".into(),
                port: 53,
                pool_cidr: "100.64.0.0/10".into(),
                subnet_prefix_len: 14,
                cache_size: 10000,
                slot: 0,
                active_cidr: "100.64.0.0/14".into(),
            },
            heartbeat_interval_ms: 2000,
            lease_timeout_ms: 6000,
        }),
        Message::Attached(identity.clone()),
        Message::Ping(identity.clone()),
        Message::Pong(identity.clone()),
        Message::Stop(identity.clone()),
        Message::Stopped(identity),
        Message::Error(ErrorMessage {
            session: None,
            code: "BUSY".into(),
            message: "busy".into(),
        }),
    ];
    for message in messages {
        message.validate().unwrap();
        assert_eq!(decode(&encode(&message).unwrap()).unwrap(), message);
    }
}

#[test]
fn encoded_packets_enforce_the_size_limit() {
    let mut error = ErrorMessage {
        session: None,
        code: "ERROR".into(),
        message: String::new(),
    };
    let overhead = encode(&Message::Error(error.clone())).unwrap().len();
    error.message = "x".repeat(MAX_PACKET_SIZE - overhead);
    let message = Message::Error(error.clone());
    let packet = encode(&message).unwrap();
    assert_eq!(packet.len(), MAX_PACKET_SIZE);
    assert_eq!(decode(&packet).unwrap(), message);
    error.message.push('x');
    assert!(matches!(encode(&Message::Error(error)), Err(CodecError::InvalidSize)));
}

#[test]
fn malformed_headers_and_bodies_are_rejected() {
    let packet = encode(&hello()).unwrap();
    assert!(matches!(decode(&packet[..7]), Err(CodecError::InvalidSize)));
    assert!(matches!(
        decode(&vec![0; MAX_PACKET_SIZE + 1]),
        Err(CodecError::InvalidSize)
    ));
    let mut invalid = packet.clone();
    invalid[0] ^= 1;
    assert!(matches!(decode(&invalid), Err(CodecError::InvalidMagic)));
    invalid = packet.clone();
    invalid[5] = 2;
    assert!(matches!(decode(&invalid), Err(CodecError::InvalidVersion(2))));
    invalid = packet.clone();
    invalid[7] = 99;
    assert!(matches!(decode(&invalid), Err(CodecError::InvalidType(99))));
    invalid = packet.clone();
    invalid.pop();
    assert!(matches!(decode(&invalid), Err(CodecError::Json(_))));
    invalid = packet;
    invalid.push(0);
    assert!(matches!(decode(&invalid), Err(CodecError::Json(_))));
}

#[test]
fn hello_rejects_invalid_generation_and_unknown_fields() {
    for body in [
        r#"{"session_name":"test","attach_seq":-1,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
        r#"{"session_name":"test","attach_seq":1.5,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
        r#"{"session_name":"test","attach_seq":18446744073709551616,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
        r#"{"session_name":"test","attach_seq":0,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32","extra":true}"#,
        r#"{"attach_seq":0,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
        r#"{"session_name":42,"attach_seq":0,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
    ] {
        let mut packet = b"CSBR\0\x01\0\x01".to_vec();
        packet.extend_from_slice(body.as_bytes());
        assert!(matches!(decode(&packet), Err(CodecError::Json(_))));
    }
}
