use container_net_socks_bridge::common::protocol::codec::{CodecError, MAX_PACKET_SIZE, decode, encode};
use container_net_socks_bridge::common::protocol::message::{
    AttachTun, ErrorMessage, Hello, MapDnsOffer, Message, Offer, SessionKey, SessionMessage, Status,
};

fn hello() -> Message {
    Message::Hello(Hello {
        attach_seq: u64::MAX,
        interface: "tun0".into(),
        mtu: 1500,
        ipv4_cidr: "198.18.0.1/32".into(),
    })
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
            session: session.clone(),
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
        Message::Status(Status {
            session,
            control_alive: true,
            worker_alive: true,
            last_error: None,
        }),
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
fn oversized_encoded_body_is_rejected() {
    let message = Message::Error(ErrorMessage {
        session: None,
        code: "ERROR".into(),
        message: "x".repeat(MAX_PACKET_SIZE),
    });
    assert!(matches!(encode(&message), Err(CodecError::InvalidSize)));
}

#[test]
fn semantic_validation_rejects_invalid_metadata() {
    let invalid = Message::Hello(Hello {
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
fn session_payloads_and_diagnostic_strings_are_bounded() {
    let session = SessionKey {
        sink_epoch: [1; 16],
        session_id: 1,
    };
    for length in [1024, 1025] {
        let status = Message::Status(Status {
            session: session.clone(),
            control_alive: true,
            worker_alive: false,
            last_error: Some("x".repeat(length)),
        });
        assert_eq!(status.validate().is_ok(), length <= 1024);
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

#[test]
fn malformed_headers_and_lengths_are_rejected() {
    let packet = encode(&hello()).unwrap();
    assert!(matches!(decode(&packet[..11]), Err(CodecError::InvalidSize)));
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
    invalid = packet;
    invalid.push(0);
    assert!(matches!(decode(&invalid), Err(CodecError::InvalidLength)));
}

#[test]
fn hello_rejects_invalid_generation_and_unknown_fields() {
    for body in [
        r#"{"attach_seq":-1,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
        r#"{"attach_seq":1.5,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
        r#"{"attach_seq":18446744073709551616,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32"}"#,
        r#"{"attach_seq":0,"interface":"tun0","mtu":1500,"ipv4_cidr":"198.18.0.1/32","extra":true}"#,
    ] {
        let mut packet = b"CSBR\0\x01\0\x01".to_vec();
        packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
        packet.extend_from_slice(body.as_bytes());
        assert!(matches!(decode(&packet), Err(CodecError::Json(_))));
    }
}
