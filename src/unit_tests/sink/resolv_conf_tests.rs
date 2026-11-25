use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::{Arc, Mutex};

use super::super::config::SinkConfig;
use super::update;
use crate::common::error::ErrorKind;
use crate::unit_test_kit::support::parse;

fn startup_config(directory: &Path) -> SinkConfig {
    let mut config = parse("").unwrap();
    config.instance.lock_path = directory.join("instance.lock");
    config.control.socket_path = directory.join("control.sock");
    config.mapdns.auto_resolv_conf_path = Some(directory.join("resolv.conf"));
    config
}

#[derive(Clone, Default)]
struct StartupLog(Arc<Mutex<Vec<u8>>>);

impl Write for StartupLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn resolver_update_preserves_inode_metadata_and_updates_existing_readers() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = startup_config(directory.path());
    let path = config.mapdns.auto_resolv_conf_path.as_deref().unwrap();
    fs::write(
        path,
        "# old resolver with extra options\nnameserver 203.0.113.100\nsearch example.test\n",
    )
    .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    let before = fs::metadata(path).unwrap();
    let mut reader = File::open(path).unwrap();
    for address in ["198.18.0.2", "192.0.2.222", "192.0.2.2"] {
        config.mapdns.address = address.into();
        update(&config.mapdns).unwrap();
        let expected = format!("nameserver {address}\n");
        assert_eq!(fs::read_to_string(path).unwrap(), expected);
        reader.rewind().unwrap();
        let mut observed = String::new();
        reader.read_to_string(&mut observed).unwrap();
        assert_eq!(observed, expected);
        let after = fs::metadata(path).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(
            (after.uid(), after.gid(), after.mode()),
            (before.uid(), before.gid(), before.mode())
        );
        assert_eq!(after.len(), expected.len() as u64);
    }
}

#[test]
fn resolver_update_does_not_create_a_missing_file() {
    let directory = tempfile::tempdir().unwrap();
    let config = startup_config(directory.path());
    let error = update(&config.mapdns).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceNotFound);
    assert!(!config.mapdns.auto_resolv_conf_path.as_deref().unwrap().exists());
}

#[test]
fn resolver_update_rejects_symlinks_and_directories() {
    let directory = tempfile::tempdir().unwrap();
    let config = startup_config(directory.path());
    let path = config.mapdns.auto_resolv_conf_path.as_deref().unwrap();
    let target = directory.path().join("target.conf");
    fs::write(&target, "unchanged\n").unwrap();
    symlink(&target, path).unwrap();
    let error = update(&config.mapdns).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidPathType);
    assert_eq!(fs::read_to_string(&target).unwrap(), "unchanged\n");

    fs::remove_file(path).unwrap();
    fs::create_dir(path).unwrap();
    let error = update(&config.mapdns).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidPathType);
    assert!(path.is_dir());
}

#[test]
fn omitted_auto_resolver_path_silently_skips_updates_on_any_port() {
    let mut input: toml::Table = include_str!("../../../configs/sink.toml").parse().unwrap();
    input["mapdns"]
        .as_table_mut()
        .unwrap()
        .remove("auto_resolv_conf_path")
        .unwrap();
    let logs = StartupLog::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        for port in [53, 5353] {
            input["mapdns"]["port"] = toml::Value::Integer(port);
            let config: SinkConfig = input.clone().try_into().unwrap();
            assert!(config.mapdns.auto_resolv_conf_path.is_none());
            config.validate().unwrap();
            update(&config.mapdns).unwrap();
        }
    });
    assert!(logs.0.lock().unwrap().is_empty());
}

#[test]
fn nonstandard_dns_port_warns_and_does_not_open_the_resolver_file() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = startup_config(directory.path());
    config.mapdns.port = 5353;
    let path = config.mapdns.auto_resolv_conf_path.as_deref().unwrap();
    let logs = StartupLog::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        update(&config.mapdns).unwrap();
        assert!(!path.exists());
        fs::write(path, "unchanged").unwrap();
        update(&config.mapdns).unwrap();
    });
    assert_eq!(fs::read_to_string(path).unwrap(), "unchanged");
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert_eq!(output.matches("skipping controlled resolv.conf update").count(), 2);
    assert!(output.contains("5353"));
}
