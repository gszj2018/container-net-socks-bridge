use std::io::{self, Cursor, Read};
use std::os::fd::AsRawFd;

use rustix::io::{Errno, fcntl_getfd};

use super::engine::EngineConfig;
use super::{MAX_CONFIG_BYTES, adopt_descriptors, check_fd, launch_value, read_config};
use crate::sink::{config::SinkConfig, mapdns};

fn example_config() -> SinkConfig {
    toml::from_str(include_str!("../../../configs/sink.toml")).unwrap()
}

fn engine(config: &SinkConfig, sequence: u64, mtu: u32) -> EngineConfig {
    let offer = mapdns::offer(config, "test-worker".into(), sequence).unwrap();
    EngineConfig::new(config, &offer, mtu)
}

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

#[test]
fn inherited_environment_and_descriptor_bounds_validate_without_global_changes() {
    use std::env::VarError;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    assert_eq!(launch_value::<i32>(Ok("3".into())).unwrap(), 3);
    for value in [
        Err(VarError::NotPresent),
        Err(VarError::NotUnicode(OsString::from_vec(vec![0xff]))),
        Ok("not-a-fd".into()),
        Ok("2147483648".into()),
    ] {
        assert!(launch_value::<i32>(value).is_err());
    }
    for (tun, lifeline) in [(-1, 3), (0, 3), (3, 1), (3, 3)] {
        assert_eq!(
            adopt_descriptors(tun, lifeline).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn raw_fd_validation_preserves_live_descriptors_and_reports_ebadf() {
    let (read, _write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    let flags = fcntl_getfd(&read).unwrap();
    assert_eq!(check_fd(read.as_raw_fd()).unwrap(), flags);
    assert_eq!(fcntl_getfd(&read).unwrap(), flags);
    for fd in [-1, i32::MAX] {
        assert_eq!(
            check_fd(fd).unwrap_err().raw_os_error(),
            Some(Errno::BADF.raw_os_error())
        );
    }
}

#[test]
fn stdin_configuration_requires_bounded_complete_utf8_input() {
    let mut yaml = engine(&example_config(), 1, 1500).yaml().unwrap();
    yaml.push('#');
    yaml.push_str(&"x".repeat(MAX_CONFIG_BYTES - yaml.len()));
    assert_eq!(read_config(Cursor::new(yaml.as_bytes())).unwrap(), yaml);
    for input in [Vec::new(), b" \n\t".to_vec(), vec![0xff]] {
        assert!(read_config(Cursor::new(input)).is_err());
    }
    let mut oversized = Cursor::new(vec![b'x'; MAX_CONFIG_BYTES * 2]);
    assert!(read_config(&mut oversized).is_err());
    assert_eq!(oversized.position(), (MAX_CONFIG_BYTES + 1) as u64);
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("secret-canary"))
        }
    }
    assert!(!read_config(Failing).unwrap_err().to_string().contains("secret-canary"));
}
