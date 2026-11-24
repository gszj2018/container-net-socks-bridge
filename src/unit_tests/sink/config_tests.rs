use std::path::Path;

use super::SinkConfig;
use crate::unit_test_kit::support::parse;

#[test]
fn sink_timeout_bounds_are_enforced() {
    for field in ["control.handshake_timeout_ms", "shutdown.drain_timeout_ms"] {
        for (value, valid) in [(0, false), (1, true), (86_400_000, true), (86_400_001, false)] {
            let config = parse(&format!("{field} = {value}")).unwrap();
            assert_eq!(config.validate().is_ok(), valid, "{field} = {value}");
        }
    }
}

#[test]
fn sink_scalar_boundaries_and_unknown_fields_are_enforced() {
    for (field, minimum, maximum) in [
        ("control.listen_backlog", 1_u64, 65535),
        ("socks5.port", 1, 65535),
        ("mapdns.port", 1, 65535),
        ("control.socket_gid", 0, 4294967294),
        ("limits.tun_mtu_min", 576, 9000),
        ("limits.tun_mtu_max", 576, 65535),
        ("watchdog.task_panic_threshold", 1, u64::from(u32::MAX)),
    ] {
        for value in [minimum, maximum] {
            let config = parse(&format!("{field} = {value}")).unwrap();
            config.validate().unwrap();
        }
        for value in [minimum as i64 - 1, maximum as i64 + 1] {
            if let Ok(config) = parse(&format!("{field} = {value}")) {
                assert!(config.validate().is_err(), "accepted {field} = {value}");
            }
        }
    }
    for (prefix, cache, valid) in [
        (31, 1_u64, true),
        (31, 2, false),
        (32, 1, false),
        (14, 262143, true),
        (14, 262144, false),
        (16, 65535, true),
        (16, 65536, false),
        (1, 2147483647, true),
        (1, 2147483648, false),
    ] {
        let pool = if prefix == 1 { "0.0.0.0/1" } else { "100.64.0.0/10" };
        let dns = if prefix == 1 { "192.0.2.2" } else { "198.18.0.2" };
        let input = format!(
            "[mapdns]\naddress = '{dns}'\npool_cidr = '{pool}'\nsubnet_prefix_len = {prefix}\ncache_size = {cache}"
        );
        let config = parse(&input).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "/{prefix} with cache {cache}");
    }
    for table in [
        "control", "instance", "limits", "session", "socks5", "mapdns", "shutdown", "watchdog", "logging", "unknown",
    ] {
        assert!(parse(&format!("[{table}]\nunknown = 1")).is_err(), "accepted {table}");
    }
    for field in [
        "control.socket_path",
        "instance.lock_path",
        "mapdns.auto_resolv_conf_path",
    ] {
        let input = format!("{field} = \"/bad\\u0000value\"");
        let config = parse(&input).unwrap();
        assert!(config.validate().is_err(), "accepted NUL in {field}");
    }
    for (user, password) in [("bad\\u0000user", "secret"), ("user", "bad\\u0000secret")] {
        let config = parse(&format!("[socks5]\nusername = \"{user}\"\npassword = \"{password}\"")).unwrap();
        assert!(config.validate().is_err());
    }
}

#[test]
fn sink_capacity_and_credentials_boundaries_are_enforced() {
    for (prefix, value, valid) in [
        ("[limits]\nmax_sessions = ", 0, false),
        ("[limits]\nmax_sessions = ", 1, true),
        ("[limits]\nmax_sessions = ", 1024, true),
        ("[limits]\nmax_sessions = ", 1025, false),
        ("[limits]\nmax_pending_handshakes = ", 0, false),
        ("[limits]\nmax_pending_handshakes = ", 1, true),
        ("[limits]\nmax_pending_handshakes = ", 4096, true),
        ("[limits]\nmax_pending_handshakes = ", 4097, false),
    ] {
        let config = parse(&format!("{prefix}{value}")).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "{prefix}{value}");
    }
    for (length, valid) in [(0, false), (1, true), (255, true), (256, false)] {
        let value = "x".repeat(length);
        let input = format!("[socks5]\nusername = '{value}'\npassword = '{value}'\n");
        let config = parse(&input).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "credential length {length}");
    }
}

#[test]
fn complete_sink_override_is_accepted() {
    let input = r#"
version = 1
[control]
socket_path = "/tmp/override.sock"
socket_mode = 0o600
socket_gid = 1234
listen_backlog = 12
handshake_timeout_ms = 15000
[instance]
lock_path = "/tmp/override.lock"
[limits]
max_sessions = 20
max_pending_handshakes = 10
tun_mtu_min = 600
tun_mtu_max = 8000
[socks5]
address = "::1"
port = 1081
udp_mode = "tcp"
username = "user"
password = "secret"
[mapdns]
address = "192.0.2.2"
port = 5353
auto_resolv_conf_path = "/tmp/custom-resolv.conf"
pool_cidr = "10.64.0.0/10"
subnet_prefix_len = 16
cache_size = 2000
[shutdown]
drain_timeout_ms = 6000
[watchdog]
task_panic_threshold = 7
[logging]
level = "warn"
format = "json"
"#;
    let config: SinkConfig = toml::from_str(input).unwrap();
    config.validate().unwrap();
    assert_eq!(config.version, 1);
    assert_eq!(config.control.socket_path.to_str(), Some("/tmp/override.sock"));
    assert_eq!(
        (
            config.control.socket_mode,
            config.control.socket_gid,
            config.control.listen_backlog,
            config.control.handshake_timeout_ms
        ),
        (0o600, Some(1234), 12, 15000)
    );
    assert_eq!(config.instance.lock_path.to_str(), Some("/tmp/override.lock"));
    assert_eq!(
        (
            config.limits.max_sessions,
            config.limits.max_pending_handshakes,
            config.limits.tun_mtu_min,
            config.limits.tun_mtu_max
        ),
        (20, 10, 600, 8000)
    );
    assert_eq!(
        (
            config.socks5.address.as_str(),
            config.socks5.port,
            config.socks5.udp_mode.as_str()
        ),
        ("::1", 1081, "tcp")
    );
    assert_eq!(
        (config.socks5.username.as_deref(), config.socks5.password.as_deref()),
        (Some("user"), Some("secret"))
    );
    assert_eq!(
        (
            config.mapdns.address.as_str(),
            config.mapdns.port,
            config.mapdns.pool_cidr.as_str(),
            config.mapdns.subnet_prefix_len,
            config.mapdns.cache_size
        ),
        ("192.0.2.2", 5353, "10.64.0.0/10", 16, 2000)
    );
    assert_eq!(
        config.mapdns.auto_resolv_conf_path.as_deref(),
        Some(Path::new("/tmp/custom-resolv.conf"))
    );
    assert_eq!(config.shutdown.drain_timeout_ms, 6000);
    assert_eq!(config.watchdog.task_panic_threshold, 7);
    assert_eq!(
        (config.logging.level.as_str(), config.logging.format.as_str()),
        ("warn", "json")
    );
}

#[test]
fn socket_group_is_optional() {
    assert_eq!(parse("").unwrap().control.socket_gid, None);
    assert_eq!(
        parse("[control]\nsocket_gid = 1234").unwrap().control.socket_gid,
        Some(1234)
    );
}

#[test]
fn hello_is_checked_against_sink_policy_independently_of_generation() {
    use crate::common::protocol::message::Hello;

    let config = parse("").unwrap();
    let mut hello = Hello {
        session_name: "unnamed".into(),
        attach_seq: 0,
        interface: "tun0".into(),
        mtu: 1500,
        ipv4_cidr: "198.18.0.1/32".into(),
    };
    for sequence in [0, u64::MAX, 1, 0] {
        hello.attach_seq = sequence;
        config.validate_hello(&hello).unwrap();
    }
    for mtu in [576, 9000] {
        hello.mtu = mtu;
        config.validate_hello(&hello).unwrap();
    }
    for mtu in [575, 9001] {
        hello.mtu = mtu;
        assert!(config.validate_hello(&hello).is_err());
    }
    hello.mtu = 1500;
    for address in ["198.18.0.2/32", "100.112.0.1/32", "100.127.255.255/32", "198.18.0.1/24"] {
        hello.ipv4_cidr = address.into();
        assert!(config.validate_hello(&hello).is_err(), "accepted {address}");
    }
}

#[test]
fn unknown_fields_and_invalid_sink_settings_are_rejected() {
    assert!(parse("unknown = 1").is_err());
    assert!(parse("[control]\nunknown = 1").is_err());
    for input in [
        "version = 2",
        "[control]\nsocket_mode = 0o666",
        "[limits]\nmax_sessions = 0",
        "[socks5]\nusername = 'user'",
        "[socks5]\npassword = 'secret'",
        "[socks5]\naddress = 'proxy.example'",
        "[mapdns]\naddress = '100.112.0.1'",
        "[mapdns]\nsubnet_prefix_len = 32",
        "[mapdns]\ncache_size = 0",
        "[control]\nsocket_path = 'relative'",
        "[control]\nsocket_gid = 4294967295",
        "[control]\nlisten_backlog = 0",
        "[control]\nhandshake_timeout_ms = 0",
        "[instance]\nlock_path = 'relative'",
        "[limits]\nmax_pending_handshakes = 4097",
        "[limits]\ntun_mtu_min = 575",
        "[limits]\ntun_mtu_max = 65536",
        "[limits]\ntun_mtu_min = 9001",
        "[socks5]\nport = 0",
        "[socks5]\nudp_mode = 'off'",
        "[socks5]\nusername = ''\npassword = 'secret'",
        "[mapdns]\nport = 0",
        "[mapdns]\nauto_resolv_conf_path = 'relative'",
        "[mapdns]\nauto_resolv_conf_path = ''",
        "[mapdns]\npool_cidr = '100.64.0.1/10'",
        "[mapdns]\nsubnet_prefix_len = 9",
        "[logging]\nlevel = 'bad'",
        "[logging]\nformat = 'bad'",
    ] {
        assert!(parse(input).unwrap().validate().is_err(), "accepted {input}");
    }
}
