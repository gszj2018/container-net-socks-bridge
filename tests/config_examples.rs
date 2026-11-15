use container_net_socks_bridge::source::config::SourceConfig;

#[test]
fn source_example_loads_and_validates() {
    let config: SourceConfig = toml::from_str(include_str!("../configs/source.toml")).unwrap();
    config.validate().unwrap();
}

#[test]
fn source_file_loading_reports_missing_files_and_rejects_invalid_configuration() {
    use container_net_socks_bridge::common::config::{ConfigError, load};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source.toml");
    assert!(matches!(load::<SourceConfig>(&path), Err(ConfigError::Read(_))));
    std::fs::write(&path, "[tun]\nmtu = 575").unwrap();
    assert!(load::<SourceConfig>(&path).unwrap().validate().is_err());
    std::fs::write(&path, "[tun]\nmtu = 1400").unwrap();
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
    let config: SinkConfig = toml::from_str(include_str!("../configs/sink.toml")).unwrap();
    config.validate().unwrap();
}
