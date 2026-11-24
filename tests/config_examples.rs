use container_net_socks_bridge::source::config::SourceConfig;
use serde::de::DeserializeOwned;

const SOURCE: &str = include_str!("../configs/source.toml");
#[cfg(feature = "sink")]
const SINK: &str = include_str!("../configs/sink.toml");

fn assert_required_fields<T: DeserializeOwned>(input: &toml::Table) {
    for (key, value) in input {
        let mut incomplete = input.clone();
        incomplete.remove(key);
        assert!(
            toml::from_str::<T>(&incomplete.to_string()).is_err(),
            "accepted missing {key}"
        );
        if let Some(fields) = value.as_table() {
            for field in fields.keys() {
                let mut incomplete = input.clone();
                incomplete[key].as_table_mut().unwrap().remove(field);
                assert!(
                    toml::from_str::<T>(&incomplete.to_string()).is_err(),
                    "accepted missing {key}.{field}"
                );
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
    use container_net_socks_bridge::common::config::{ConfigError, load};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source.toml");
    assert!(matches!(load::<SourceConfig>(&path), Err(ConfigError::Read(_))));
    std::fs::write(&path, "[tun]\nmtu = 1400").unwrap();
    assert!(matches!(load::<SourceConfig>(&path), Err(ConfigError::Parse(_))));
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
fn parse_errors_do_not_expose_credentials() {
    use container_net_socks_bridge::sink::config::SinkConfig;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sink.toml");
    std::fs::write(&path, "[socks5]\npassword = 'secret-value'\ninvalid = [").unwrap();
    let error = match container_net_socks_bridge::common::config::load::<SinkConfig>(&path) {
        Ok(_) => panic!("invalid TOML unexpectedly accepted"),
        Err(error) => error,
    };
    assert!(!error.to_string().contains("secret-value"));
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
