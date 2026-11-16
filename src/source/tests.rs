use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

use crate::common::protocol::message::{MapDnsOffer, Offer, SessionKey};

use super::config::SourceConfig;
use super::recovery::Backoff;
use super::session::AttachSequence;

#[test]
fn generation_count_consumes_connections_without_rollback_and_rejects_overflow() {
    let mut sequence = AttachSequence::default();
    assert_eq!(sequence.connected().unwrap(), 0);
    assert_eq!(sequence.connected().unwrap(), 1);
    assert_eq!(sequence.connected().unwrap(), 2);
    assert_eq!(AttachSequence::default().connected().unwrap(), 0);
    assert!(AttachSequence(Some(u64::MAX)).connected().is_err());
}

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

#[test]
fn source_session_names_resolve_defaults_and_environment_without_normalization() {
    for (input, expected) in [
        ("", "unnamed"),
        ("[session]", "unnamed"),
        ("[session]\ndefault_name = ' config 容器 '", " config 容器 "),
    ] {
        let config: SourceConfig = toml::from_str(input).unwrap();
        assert_eq!(config.resolve_session_name(|| None).unwrap(), expected);
        for name in [" env 容器 ".to_owned(), "x".repeat(128), "é".repeat(64)] {
            let resolved = config.resolve_session_name(|| Some(OsString::from(&name))).unwrap();
            assert_eq!(resolved, name);
        }
        assert_eq!(config.session.default_name, expected);
    }
}

#[test]
fn invalid_session_names_are_errors_in_configuration_and_environment() {
    for name in [
        String::new(),
        " \u{2003} ".into(),
        "x".repeat(129),
        "é".repeat(65),
        "line\nbreak".into(),
        "tab\tname".into(),
        "nul\0name".into(),
        "delete\u{7f}".into(),
        "control\u{85}".into(),
    ] {
        let config = SourceConfig::default();
        let error = config.resolve_session_name(|| Some(OsString::from(&name))).unwrap_err();
        assert!(error.to_string().contains("CNET_SBR_SESSION_NAME"));
        if !name.is_empty() {
            assert!(!error.to_string().contains(&name));
        }
        let mut config = config;
        config.session.default_name = name;
        assert!(config.validate().is_err());
        let error = config.resolve_session_name(|| panic!("invalid config must fail before environment lookup"));
        assert!(error.unwrap_err().to_string().contains("session.default_name"));
    }
    let error = SourceConfig::default()
        .resolve_session_name(|| Some(OsString::from_vec(vec![0xff])))
        .unwrap_err();
    assert!(error.to_string().contains("CNET_SBR_SESSION_NAME must be valid UTF-8"));
    assert!(toml::from_str::<SourceConfig>("[session]\ndefault_name = 123").is_err());
}

#[test]
fn source_timeout_bounds_are_enforced() {
    for (section, key, related) in [
        ("control", "connect_timeout_ms", ""),
        ("control", "handshake_timeout_ms", ""),
        ("control", "pong_timeout_ms", ""),
        ("network", "configure_timeout_ms", ""),
        (
            "recovery",
            "initial_backoff_ms",
            "max_backoff_ms = 86400000\nrejection_backoff_ms = 86400000\n",
        ),
        (
            "recovery",
            "max_backoff_ms",
            "initial_backoff_ms = 1\nrejection_backoff_ms = 86400000\n",
        ),
        (
            "recovery",
            "rejection_backoff_ms",
            "initial_backoff_ms = 1\nmax_backoff_ms = 1\n",
        ),
        ("recovery", "stable_reset_ms", ""),
        ("monitor", "poll_interval_ms", ""),
        ("shutdown", "stop_timeout_ms", ""),
    ] {
        for (value, valid) in [(0_u64, false), (1, true), (86_400_000, true), (86_400_001, false)] {
            let config: SourceConfig = toml::from_str(&format!("[{section}]\n{key} = {value}\n{related}")).unwrap();
            assert_eq!(config.validate().is_ok(), valid, "{section}.{key} = {value}");
        }
    }
}

#[test]
fn unix_socket_path_byte_limit_and_invalid_types_are_enforced() {
    for (path, valid) in [
        (format!("/{}", "a".repeat(106)), true),
        (format!("/{}", "a".repeat(107)), false),
        (format!("/{}", "é".repeat(53)), true),
        (format!("/{}", "é".repeat(54)), false),
    ] {
        let input = format!("[control]\nsocket_path = '{path}'\n");
        let config: SourceConfig = toml::from_str(&input).unwrap();
        assert_eq!(config.validate().is_ok(), valid);
    }
    for invalid in ["-1", "1.5", "'1ms'", "18446744073709551616"] {
        let input = format!("[control]\nconnect_timeout_ms = {invalid}\n");
        assert!(toml::from_str::<SourceConfig>(&input).is_err());
    }
    assert!(toml::from_str::<SourceConfig>("version = 1\nversion = 1\n").is_err());
}

#[test]
fn source_interface_and_address_boundaries_are_enforced() {
    for (name, valid) in [
        ("a", true),
        ("abcdefghijklmno", true),
        ("abcdefghijklmnop", false),
        ("", false),
        (".", false),
        ("..", false),
        ("lo", false),
        ("a:b", false),
        ("a b", false),
    ] {
        let config: SourceConfig = toml::from_str(&format!("[tun]\nname = '{name}'")).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "interface {name:?}");
    }
    for (mtu, valid) in [(575, false), (576, true), (65535, true), (65536, false)] {
        let config: SourceConfig = toml::from_str(&format!("[tun]\nmtu = {mtu}")).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "MTU {mtu}");
    }
    for address in [
        "0.0.0.0/32",
        "127.0.0.1/32",
        "224.0.0.1/32",
        "255.255.255.255/32",
        "::1/32",
        "192.0.2.1/31",
    ] {
        let config: SourceConfig = toml::from_str(&format!("[tun]\nipv4_cidr = '{address}'")).unwrap();
        assert!(config.validate().is_err(), "accepted {address}");
    }
}

#[test]
fn source_rejects_unknown_fields_in_every_table() {
    for table in [
        "control", "session", "tun", "network", "recovery", "monitor", "shutdown", "logging", "unknown",
    ] {
        assert!(
            toml::from_str::<SourceConfig>(&format!("[{table}]\nunknown = 1")).is_err(),
            "accepted {table}"
        );
    }
}

fn parse(input: &str) -> Result<SourceConfig, toml::de::Error> {
    toml::from_str(input)
}

#[test]
fn defaults_and_overrides_validate() {
    let defaults = parse("").unwrap();
    defaults.validate().unwrap();
    assert_eq!(defaults.version, 1);
    assert_eq!(
        defaults.control.socket_path.to_str(),
        Some("/run/cnet-sbr/control.sock")
    );
    assert_eq!(
        (
            defaults.control.connect_timeout_ms,
            defaults.control.handshake_timeout_ms,
            defaults.control.pong_timeout_ms
        ),
        (5000, 10000, 6000)
    );
    assert_eq!(
        (
            defaults.tun.name.as_str(),
            defaults.tun.ipv4_cidr.as_str(),
            defaults.tun.mtu
        ),
        ("tun0", "198.18.0.1/32", 1500)
    );
    assert_eq!(defaults.network.configure_timeout_ms, 5000);
    assert_eq!(
        (
            defaults.recovery.initial_backoff_ms,
            defaults.recovery.max_backoff_ms,
            defaults.recovery.rejection_backoff_ms,
            defaults.recovery.stable_reset_ms
        ),
        (200, 10000, 30000, 30000)
    );
    assert_eq!(defaults.monitor.poll_interval_ms, 2000);
    assert_eq!(defaults.shutdown.stop_timeout_ms, 8000);
    assert_eq!(
        (defaults.logging.level.as_str(), defaults.logging.format.as_str()),
        ("info", "text")
    );
    let configured = parse("[tun]\nname = 'tun9'\nmtu = 1400\n[control]\nconnect_timeout_ms = 1234\n").unwrap();
    configured.validate().unwrap();
    assert_eq!(configured.tun.name, "tun9");
    assert_eq!(configured.tun.mtu, 1400);
    assert_eq!(configured.control.connect_timeout_ms, 1234);
}

#[test]
fn complete_source_override_is_accepted() {
    let input = r#"
version = 1
[control]
socket_path = "/tmp/other.sock"
connect_timeout_ms = 100
handshake_timeout_ms = 5000
pong_timeout_ms = 9000
[session]
default_name = "configured source"
[tun]
name = "test0"
ipv4_cidr = "192.0.2.1/32"
mtu = 1300
[network]
configure_timeout_ms = 4000
[recovery]
initial_backoff_ms = 100
max_backoff_ms = 5000
rejection_backoff_ms = 6000
stable_reset_ms = 9000
[monitor]
poll_interval_ms = 500
[shutdown]
stop_timeout_ms = 8000
[logging]
level = "debug"
format = "json"
"#;
    let config = parse(input).unwrap();
    config.validate().unwrap();
    assert_eq!(config.version, 1);
    assert_eq!(config.resolve_session_name(|| None).unwrap(), "configured source");
    assert_eq!(config.control.socket_path.to_str(), Some("/tmp/other.sock"));
    assert_eq!(
        (
            config.control.connect_timeout_ms,
            config.control.handshake_timeout_ms,
            config.control.pong_timeout_ms
        ),
        (100, 5000, 9000)
    );
    assert_eq!(
        (config.tun.name.as_str(), config.tun.ipv4_cidr.as_str(), config.tun.mtu),
        ("test0", "192.0.2.1/32", 1300)
    );
    assert_eq!(config.network.configure_timeout_ms, 4000);
    assert_eq!(
        (
            config.recovery.initial_backoff_ms,
            config.recovery.max_backoff_ms,
            config.recovery.rejection_backoff_ms,
            config.recovery.stable_reset_ms
        ),
        (100, 5000, 6000, 9000)
    );
    assert_eq!(config.monitor.poll_interval_ms, 500);
    assert_eq!(config.shutdown.stop_timeout_ms, 8000);
    assert_eq!(
        (config.logging.level.as_str(), config.logging.format.as_str()),
        ("debug", "json")
    );
}

#[test]
fn offer_must_match_generation_and_source_settings() {
    let config = SourceConfig::default();
    let mut offer = offered_policy();
    offer.validate().unwrap();
    config.validate_offer(&offer, 1).unwrap();
    assert!(config.validate_offer(&offer, 0).is_err());
    offer.mapdns.address = "198.18.0.1".into();
    assert!(config.validate_offer(&offer, 1).is_err());
}

fn offered_policy() -> Offer {
    Offer {
        session: SessionKey {
            sink_epoch: [1; 16],
            session_id: 1,
        },
        mapdns: MapDnsOffer {
            address: "198.18.0.2".into(),
            port: 53,
            pool_cidr: "100.64.0.0/10".into(),
            subnet_prefix_len: 14,
            cache_size: 10000,
            slot: 1,
            active_cidr: "100.68.0.0/14".into(),
        },
        heartbeat_interval_ms: 2000,
        lease_timeout_ms: 6000,
    }
}

#[test]
fn offer_rejects_invalid_session_mapping_and_heartbeat_metadata() {
    let cases: &[fn(&mut Offer)] = &[
        |offer| offer.session.session_id = 0,
        |offer| offer.mapdns.address = "127.0.0.1".into(),
        |offer| offer.mapdns.address = "100.64.0.1".into(),
        |offer| offer.mapdns.pool_cidr = "100.64.0.1/10".into(),
        |offer| offer.mapdns.pool_cidr = "198.18.0.0/24".into(),
        |offer| offer.mapdns.active_cidr = "100.72.0.0/14".into(),
        |offer| offer.mapdns.slot = 17,
        |offer| offer.mapdns.subnet_prefix_len = 9,
        |offer| offer.mapdns.subnet_prefix_len = 33,
        |offer| offer.mapdns.cache_size = 0,
        |offer| offer.mapdns.cache_size = 262144,
        |offer| offer.mapdns.port = 0,
        |offer| offer.heartbeat_interval_ms = 0,
        |offer| offer.heartbeat_interval_ms = u64::MAX,
        |offer| offer.lease_timeout_ms = 5999,
        |offer| offer.lease_timeout_ms = u64::MAX,
    ];
    for change in cases {
        let mut offer = offered_policy();
        change(&mut offer);
        assert!(
            SourceConfig::default().validate_offer(&offer, 1).is_err(),
            "accepted {offer:?}"
        );
    }
    let mut config = SourceConfig::default();
    config.tun.ipv4_cidr = "100.64.0.1/32".into();
    assert!(config.validate_offer(&offered_policy(), 1).is_err());
}

#[test]
fn offer_lease_and_pong_thresholds_accept_equality_and_reject_shorter_timeouts() {
    let mut config = SourceConfig::default();
    config.control.pong_timeout_ms = 6002;
    let mut offer = offered_policy();
    offer.heartbeat_interval_ms = 3001;
    for (lease, valid) in [(9002, false), (9003, true), (9004, true)] {
        offer.lease_timeout_ms = lease;
        assert_eq!(offer.validate().is_ok(), valid, "lease = {lease}");
        assert_eq!(config.validate_offer(&offer, 1).is_ok(), valid, "lease = {lease}");
    }
    offer.lease_timeout_ms = 9003;
    offer.validate().unwrap();
    for (pong_timeout, valid) in [(6001, false), (6002, true), (6003, true)] {
        config.control.pong_timeout_ms = pong_timeout;
        assert_eq!(
            config.validate_offer(&offer, 1).is_ok(),
            valid,
            "PONG timeout = {pong_timeout}"
        );
    }
}

#[test]
fn offer_slot_cannot_wrap_to_a_valid_slot_during_stateless_validation() {
    let mut offer = offered_policy();
    offer.mapdns.slot = 17;
    assert!(offer.validate().is_err());
}

#[test]
fn offer_accepts_custom_pools_generations_and_equal_prefix_fallback() {
    use crate::common::mapdns::Ipv4Cidr;

    let config = SourceConfig::default();
    for (pool, prefix, cache) in [
        ("10.16.0.0/12", 16, 10000),
        ("192.0.2.0/24", 24, 255),
        ("192.0.2.0/24", 31, 1),
    ] {
        for sequence in [0, 1, 15, u64::MAX] {
            let selection = pool
                .parse::<Ipv4Cidr>()
                .unwrap()
                .select_subnet(prefix, sequence)
                .unwrap();
            let mut offer = offered_policy();
            offer.mapdns.pool_cidr = pool.into();
            offer.mapdns.subnet_prefix_len = prefix;
            offer.mapdns.cache_size = cache;
            offer.mapdns.slot = selection.slot;
            offer.mapdns.active_cidr = selection.subnet.to_string();
            config.validate_offer(&offer, sequence).unwrap();
        }
    }
}

#[test]
fn rejects_unknown_fields_and_invalid_values() {
    assert!(parse("unexpected = 1").is_err());
    assert!(parse("[tun]\nunknown = 1").is_err());
    for config in [
        "version = 2",
        "[control]\nsocket_path = 'relative'",
        "[tun]\nname = 'lo'",
        "[tun]\nmtu = 575",
        "[tun]\nipv4_cidr = '198.18.0.1/24'",
        "[recovery]\ninitial_backoff_ms = 10001",
        "[logging]\nlevel = 'verbose'",
        "[shutdown]\nstop_timeout_ms = 0",
        "[control]\nhandshake_timeout_ms = 86400001",
        "[control]\npong_timeout_ms = 0",
        "[network]\nconfigure_timeout_ms = 0",
        "[recovery]\nmax_backoff_ms = 0",
        "[recovery]\nrejection_backoff_ms = 1",
        "[recovery]\nstable_reset_ms = 0",
        "[monitor]\npoll_interval_ms = 0",
        "[logging]\nformat = 'yaml'",
        "[tun]\nname = 'bad/name'",
        "[tun]\nipv4_cidr = '127.0.0.1/32'",
        "[tun]\nmtu = 65536",
    ] {
        assert!(parse(config).unwrap().validate().is_err(), "accepted {config}");
    }
}
