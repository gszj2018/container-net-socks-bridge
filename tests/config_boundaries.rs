use container_net_socks_bridge::source::config::SourceConfig;

#[test]
fn source_timeout_bounds_are_enforced() {
    for (section, key, related) in [
        ("control", "connect_timeout_ms", ""),
        ("control", "handshake_timeout_ms", ""),
        ("control", "pong_warn_timeout_ms", ""),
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
        ("monitor", "reconcile_interval_ms", ""),
        ("monitor", "tun_gone_warn_after_ms", ""),
        ("monitor", "warning_repeat_interval_ms", ""),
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
        "control", "tun", "network", "recovery", "monitor", "shutdown", "logging", "unknown",
    ] {
        assert!(
            toml::from_str::<SourceConfig>(&format!("[{table}]\nunknown = 1")).is_err(),
            "accepted {table}"
        );
    }
}

#[cfg(feature = "sink")]
#[test]
fn sink_timeout_bounds_and_relationships_are_enforced() {
    use container_net_socks_bridge::sink::config::SinkConfig;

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

#[cfg(feature = "sink")]
#[test]
fn sink_scalar_boundaries_and_unknown_fields_are_enforced() {
    use container_net_socks_bridge::sink::config::SinkConfig;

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

#[cfg(feature = "sink")]
#[test]
fn sink_capacity_and_credentials_boundaries_are_enforced() {
    use container_net_socks_bridge::sink::config::SinkConfig;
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
