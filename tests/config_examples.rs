use std::path::Path;

use container_net_socks_bridge::common::config::{ConfigError, FileConfig, load};
use container_net_socks_bridge::source::config::SourceConfig;

const SOURCE: &str = include_str!("../configs/source.toml");
#[cfg(feature = "sink")]
const SINK: &str = include_str!("../configs/sink.toml");

fn load_error<T: FileConfig>(path: &Path, input: &str) -> ConfigError {
    std::fs::write(path, input).unwrap();
    load::<T>(path).err().expect("invalid configuration accepted")
}

fn assert_missing<T: FileConfig>(path: &Path, input: &str, expected: &str) {
    let error = load_error::<T>(path, input);
    assert_eq!(
        error.to_string(),
        format!("missing required configuration item: {expected}")
    );
    assert!(matches!(error, ConfigError::MissingRequiredField(name) if name == expected));
}

fn assert_required_fields<T: FileConfig>(input: &toml::Table) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("incomplete.toml");
    for (key, value) in input {
        let mut incomplete = input.clone();
        incomplete.remove(key);
        assert_missing::<T>(&path, &incomplete.to_string(), key);
        if let Some(fields) = value.as_table() {
            for field in fields.keys() {
                let mut incomplete = input.clone();
                incomplete[key].as_table_mut().unwrap().remove(field);
                assert_missing::<T>(&path, &incomplete.to_string(), field);
            }
        }
    }
}

#[test]
fn source_example_loads_and_validates() {
    let config: SourceConfig = toml::from_str(SOURCE).unwrap();
    config.validate().unwrap();
}

#[test]
fn source_requires_every_example_field_and_table() {
    let input = SOURCE.parse().unwrap();
    assert_required_fields::<SourceConfig>(&input);
}

#[test]
fn source_file_loading_reports_missing_files_and_rejects_invalid_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source.toml");
    assert!(matches!(load::<SourceConfig>(&path), Err(ConfigError::Read(_))));
    assert_missing::<SourceConfig>(&path, "", "version");
    let mut input: toml::Table = SOURCE.parse().unwrap();
    input["tun"]["mtu"] = toml::Value::Integer(575);
    std::fs::write(&path, input.to_string()).unwrap();
    assert!(load::<SourceConfig>(&path).unwrap().validate().is_err());
    input["tun"]["mtu"] = toml::Value::Integer(1400);
    std::fs::write(&path, input.to_string()).unwrap();
    load::<SourceConfig>(&path).unwrap().validate().unwrap();
}

#[cfg(feature = "sink")]
#[test]
fn sink_diagnostics_do_not_echo_inputs_or_credentials() {
    use container_net_socks_bridge::sink::config::SinkConfig;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sink.toml");
    let mut example: toml::Table = SINK.parse().unwrap();
    let socks5 = example["socks5"].as_table_mut().unwrap();
    socks5.insert("username".into(), "usercanary".into());
    socks5.insert("password".into(), "credentialcanary".into());
    socks5.remove("udp_mode").unwrap();
    assert_missing::<SinkConfig>(&path, &example.to_string(), "udp_mode");
    for input in [
        "[socks5]\npassword = 'credentialcanary' [",
        "version = 'missing field `credentialcanary`'",
        "'missing field `credentialcanary`' = 1",
    ] {
        let error = load_error::<SinkConfig>(&path, input);
        assert!(matches!(error, ConfigError::Parse(_)));
        assert_eq!(error.to_string(), "invalid TOML configuration");
    }
}

#[cfg(feature = "sink")]
#[test]
fn sink_example_loads_and_validates() {
    use container_net_socks_bridge::sink::config::SinkConfig;
    let config: SinkConfig = toml::from_str(SINK).unwrap();
    config.validate().unwrap();
}

#[cfg(feature = "sink")]
#[test]
fn sink_requires_every_table_and_accepts_omission_only_for_optional_fields() {
    use container_net_socks_bridge::sink::config::SinkConfig;

    let mut input: toml::Table = SINK.parse().unwrap();
    input["mapdns"]
        .as_table_mut()
        .unwrap()
        .remove("auto_resolv_conf_path")
        .unwrap();
    let config: SinkConfig = toml::from_str(&input.to_string()).unwrap();
    config.validate().unwrap();
    assert!(config.mapdns.auto_resolv_conf_path.is_none());
    assert!(config.control.socket_gid.is_none());
    assert!(config.socks5.username.is_none() && config.socks5.password.is_none());
    assert_required_fields::<SinkConfig>(&input);
}
