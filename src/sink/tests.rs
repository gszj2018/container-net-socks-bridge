use super::config::SinkConfig;

#[test]
fn sink_timeout_bounds_and_relationships_are_enforced() {
    let baseline = [
        ("control.handshake_timeout_ms", 86_400_000_u64),
        ("session.heartbeat_interval_ms", 1),
        ("session.lease_timeout_ms", 86_400_000),
        ("worker.startup_timeout_ms", 1),
        ("worker.stop_timeout_ms", 1),
        ("worker.reap_timeout_ms", 1),
        ("shutdown.drain_timeout_ms", 86_400_000),
    ];
    for (field, minimum, maximum) in [
        ("control.handshake_timeout_ms", 2, 86_400_000),
        ("session.heartbeat_interval_ms", 1, 28_800_000),
        ("session.lease_timeout_ms", 3, 86_400_000),
        ("worker.startup_timeout_ms", 1, 86_399_999),
        ("worker.stop_timeout_ms", 1, 86_399_999),
        ("worker.reap_timeout_ms", 1, 86_399_999),
        ("shutdown.drain_timeout_ms", 2, 86_400_000),
    ] {
        for (value, valid) in [
            (0, false),
            (minimum, true),
            (maximum, true),
            (maximum + 1, false),
            (86_400_001, false),
        ] {
            let input: String = baseline
                .iter()
                .map(|(key, default)| {
                    let value = if *key == field { value } else { *default };
                    format!("{key} = {value}\n")
                })
                .collect();
            let config: SinkConfig = toml::from_str(&input).unwrap();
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
    ] {
        for value in [minimum, maximum] {
            let config: SinkConfig = toml::from_str(&format!("{field} = {value}")).unwrap();
            config.validate().unwrap();
        }
        for value in [minimum as i64 - 1, maximum as i64 + 1] {
            if let Ok(config) = toml::from_str::<SinkConfig>(&format!("{field} = {value}")) {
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
        (1, 2147483647, true),
        (1, 2147483648, false),
    ] {
        let pool = if prefix == 1 { "0.0.0.0/1" } else { "100.64.0.0/10" };
        let dns = if prefix == 1 { "192.0.2.2" } else { "198.18.0.2" };
        let input = format!(
            "[mapdns]\naddress = '{dns}'\npool_cidr = '{pool}'\nsubnet_prefix_len = {prefix}\ncache_size = {cache}"
        );
        let config: SinkConfig = toml::from_str(&input).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "/{prefix} with cache {cache}");
    }
    for table in [
        "control", "instance", "limits", "session", "worker", "socks5", "mapdns", "shutdown", "logging", "unknown",
    ] {
        assert!(
            toml::from_str::<SinkConfig>(&format!("[{table}]\nunknown = 1")).is_err(),
            "accepted {table}"
        );
    }
    for field in ["control.socket_path", "instance.lock_path"] {
        let input = format!("{field} = \"/bad\\u0000value\"");
        let config: SinkConfig = toml::from_str(&input).unwrap();
        assert!(config.validate().is_err(), "accepted NUL in {field}");
    }
    for (user, password) in [("bad\\u0000user", "secret"), ("user", "bad\\u0000secret")] {
        let config: SinkConfig =
            toml::from_str(&format!("[socks5]\nusername = \"{user}\"\npassword = \"{password}\"")).unwrap();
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
        let config: SinkConfig = toml::from_str(&format!("{prefix}{value}")).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "{prefix}{value}");
    }
    for (length, valid) in [(0, false), (1, true), (255, true), (256, false)] {
        let value = "x".repeat(length);
        let input = format!("[socks5]\nusername = '{value}'\npassword = '{value}'\n");
        let config: SinkConfig = toml::from_str(&input).unwrap();
        assert_eq!(config.validate().is_ok(), valid, "credential length {length}");
    }
}

fn parse(input: &str) -> Result<SinkConfig, toml::de::Error> {
    toml::from_str(input)
}

#[test]
fn defaults_and_explicit_proxy_credentials_validate() {
    let defaults = parse("").unwrap();
    defaults.validate().unwrap();
    assert_eq!(defaults.version, 1);
    assert_eq!(
        defaults.control.socket_path.to_str(),
        Some("/run/cnet-sbr/control.sock")
    );
    assert_eq!(
        (
            defaults.control.socket_mode,
            defaults.control.listen_backlog,
            defaults.control.handshake_timeout_ms
        ),
        (0o660, 64, 10000)
    );
    assert_eq!(
        defaults.instance.lock_path.to_str(),
        Some("/run/cnet-sbr-sink/instance.lock")
    );
    assert_eq!(
        (
            defaults.limits.max_sessions,
            defaults.limits.max_pending_handshakes,
            defaults.limits.tun_mtu_min,
            defaults.limits.tun_mtu_max
        ),
        (64, 32, 576, 9000)
    );
    assert_eq!(
        (
            defaults.session.heartbeat_interval_ms,
            defaults.session.lease_timeout_ms
        ),
        (2000, 6000)
    );
    assert_eq!(
        (
            defaults.worker.startup_timeout_ms,
            defaults.worker.stop_timeout_ms,
            defaults.worker.reap_timeout_ms
        ),
        (5000, 3000, 2000)
    );
    assert_eq!(
        (
            defaults.socks5.address.as_str(),
            defaults.socks5.port,
            defaults.socks5.udp_mode.as_str()
        ),
        ("127.0.0.1", 1080, "udp")
    );
    assert!(defaults.socks5.username.is_none() && defaults.socks5.password.is_none());
    assert_eq!(
        (
            defaults.mapdns.address.as_str(),
            defaults.mapdns.port,
            defaults.mapdns.pool_cidr.as_str(),
            defaults.mapdns.subnet_prefix_len,
            defaults.mapdns.cache_size
        ),
        ("198.18.0.2", 53, "100.64.0.0/10", 14, 10000)
    );
    assert_eq!(defaults.shutdown.drain_timeout_ms, 15000);
    assert_eq!(
        (defaults.logging.level.as_str(), defaults.logging.format.as_str()),
        ("info", "text")
    );
    let config = parse("[socks5]\nusername = 'user'\npassword = 'secret'\n[mapdns]\nsubnet_prefix_len = 15\n").unwrap();
    config.validate().unwrap();
    assert_eq!(config.socks5.username.as_deref(), Some("user"));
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
[session]
heartbeat_interval_ms = 1000
lease_timeout_ms = 4000
[worker]
startup_timeout_ms = 4000
stop_timeout_ms = 2000
reap_timeout_ms = 1000
[socks5]
address = "::1"
port = 1081
udp_mode = "tcp"
username = "user"
password = "secret"
[mapdns]
address = "192.0.2.2"
port = 5353
pool_cidr = "10.64.0.0/10"
subnet_prefix_len = 16
cache_size = 2000
[shutdown]
drain_timeout_ms = 6000
[logging]
level = "warn"
format = "json"
"#;
    let config = parse(input).unwrap();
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
        (0o600, 1234, 12, 15000)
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
        (config.session.heartbeat_interval_ms, config.session.lease_timeout_ms),
        (1000, 4000)
    );
    assert_eq!(
        (
            config.worker.startup_timeout_ms,
            config.worker.stop_timeout_ms,
            config.worker.reap_timeout_ms
        ),
        (4000, 2000, 1000)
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
    assert_eq!(config.shutdown.drain_timeout_ms, 6000);
    assert_eq!(
        (config.logging.level.as_str(), config.logging.format.as_str()),
        ("warn", "json")
    );
}

#[test]
fn effective_group_is_used_as_default() {
    let expected = rustix::process::getegid().as_raw();
    assert_eq!(parse("").unwrap().control.socket_gid, expected);
    assert_eq!(parse("[control]\nsocket_gid = 1234").unwrap().control.socket_gid, 1234);
}

#[test]
fn hello_is_checked_against_sink_policy_independently_of_generation() {
    use crate::common::protocol::message::Hello;

    let config = SinkConfig::default();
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
    for address in ["198.18.0.2/32", "100.64.0.1/32", "100.127.255.255/32", "198.18.0.1/24"] {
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
        "[session]\nlease_timeout_ms = 5999",
        "[worker]\nstartup_timeout_ms = 10000",
        "[socks5]\nusername = 'user'",
        "[socks5]\naddress = 'proxy.example'",
        "[mapdns]\naddress = '100.64.0.1'",
        "[mapdns]\nsubnet_prefix_len = 32",
        "[mapdns]\ncache_size = 0",
        "[shutdown]\ndrain_timeout_ms = 4999",
        "[control]\nsocket_path = 'relative'",
        "[control]\nsocket_gid = 4294967295",
        "[control]\nlisten_backlog = 0",
        "[control]\nhandshake_timeout_ms = 0",
        "[instance]\nlock_path = 'relative'",
        "[limits]\nmax_pending_handshakes = 4097",
        "[limits]\ntun_mtu_min = 575",
        "[limits]\ntun_mtu_max = 65536",
        "[limits]\ntun_mtu_min = 9001",
        "[session]\nheartbeat_interval_ms = 0",
        "[worker]\nstop_timeout_ms = 0",
        "[worker]\nreap_timeout_ms = 0",
        "[socks5]\nport = 0",
        "[socks5]\nudp_mode = 'off'",
        "[socks5]\nusername = ''\npassword = 'secret'",
        "[mapdns]\nport = 0",
        "[mapdns]\npool_cidr = '100.64.0.1/10'",
        "[mapdns]\nsubnet_prefix_len = 9",
        "[logging]\nlevel = 'bad'",
        "[logging]\nformat = 'bad'",
    ] {
        assert!(parse(input).unwrap().validate().is_err(), "accepted {input}");
    }
}
