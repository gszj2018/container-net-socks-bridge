use crate::unit_test_kit::support::{engine, example_config};

#[test]
fn yaml_uses_the_negotiated_subnet_mtu_and_proxy_policy() {
    let mut config = example_config();
    config.socks5.address = "::1".into();
    config.socks5.port = 1081;
    config.mapdns.pool_cidr = "10.64.0.0/10".into();
    config.mapdns.subnet_prefix_len = 15;
    config.mapdns.address = "192.0.2.2".into();
    config.mapdns.port = 5353;
    for mode in ["udp", "tcp"] {
        config.socks5.udp_mode = mode.into();
        let rendered = engine(&config, 1, 8000).yaml().unwrap();
        let value: yaml_serde::Value = yaml_serde::from_str(&rendered).unwrap();
        assert_eq!(value["tunnel"]["mtu"].as_u64(), Some(8000));
        assert_eq!(value["tunnel"]["multi-queue"].as_bool(), Some(false));
        assert_eq!(value["tunnel"]["icmp"].as_str(), Some("off"));
        assert_eq!(value["socks5"]["address"].as_str(), Some("::1"));
        assert_eq!(value["socks5"]["port"].as_u64(), Some(1081));
        assert_eq!(value["socks5"]["udp"].as_str(), Some(mode));
        assert!(value["socks5"].get("username").is_none());
        assert!(value["socks5"].get("password").is_none());
        assert_eq!(value["mapdns"]["address"].as_str(), Some("192.0.2.2"));
        assert_eq!(value["mapdns"]["port"].as_u64(), Some(5353));
        assert_eq!(value["mapdns"]["network"].as_str(), Some("10.66.0.0"));
        assert_eq!(value["mapdns"]["netmask"].as_str(), Some("255.254.0.0"));
        assert_eq!(value["mapdns"]["cache-size"].as_u64(), Some(10000));
        assert_eq!(value["misc"]["log-file"].as_str(), Some("stderr"));
        assert_eq!(value["misc"]["log-level"].as_str(), Some("warn"));
    }
    config.mapdns.subnet_prefix_len = 10;
    assert_eq!(
        engine(&config, 0, 1500).yaml().unwrap(),
        engine(&config, u64::MAX, 1500).yaml().unwrap()
    );
}

#[test]
fn yaml_preserves_credentials_without_turning_them_into_configuration() {
    let mut config = example_config();
    for (user, password) in [
        ("user\npassword: \"injected\"\\\u{85}\u{2028}中😀", "secret\r\n\t\u{7f}"),
        ("yes", "null"),
        (" leading ", "trailing\n"),
        ("---\ntunnel:\n  mtu: 1", "off"),
    ] {
        config.socks5.username = Some(user.into());
        config.socks5.password = Some(password.into());
        let rendered = engine(&config, 0, 1500).yaml().unwrap();
        let value: yaml_serde::Value = yaml_serde::from_str(&rendered).unwrap();
        assert_eq!(value["socks5"]["username"].as_str(), Some(user));
        assert_eq!(value["socks5"]["password"].as_str(), Some(password));
        assert_eq!(value["tunnel"]["mtu"].as_u64(), Some(1500));
        assert_eq!(value.as_mapping().unwrap().len(), 4);
    }
    let mut invalid = engine(&config, 0, 1500);
    invalid.username = Some("credential-canary".into());
    invalid.password = None;
    let error = invalid.yaml().unwrap_err().to_string();
    assert!(!error.contains("credential-canary"));
}

#[test]
fn worker_config_rejects_native_cache_and_mtu_overflow() {
    let config = example_config();
    for cache in [0, 65536, u32::MAX] {
        let mut invalid = engine(&config, 0, 1500);
        invalid.cache_size = cache;
        assert!(invalid.yaml().is_err());
    }
    for mtu in [575, 65536] {
        assert!(engine(&config, 0, mtu).yaml().is_err());
    }
    let mut narrow = engine(&config, 0, 1500);
    narrow.active_cidr = "100.64.0.0/31".into();
    narrow.cache_size = 1;
    assert!(narrow.yaml().is_ok());
    narrow.cache_size = 2;
    assert!(narrow.yaml().is_err());
}
