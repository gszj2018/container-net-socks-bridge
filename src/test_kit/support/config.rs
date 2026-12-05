//! Common configuration preparation for isolated e2e fixtures.

use std::path::Path;

pub fn role_configs(directory: &Path, source_control: &Path, resolver: &Path) -> (toml::Table, toml::Table) {
    let path = |path: &Path| toml::Value::String(path.to_str().expect("invalid sandbox path").into());
    let mut source: toml::Table = include_str!("../../../configs/source.toml").parse().unwrap();
    source["control"]["socket_path"] = path(source_control);
    source["logging"]["format"] = "json".into();

    let mut sink: toml::Table = include_str!("../../../configs/sink.toml").parse().unwrap();
    sink["control"]["socket_path"] = path(&directory.join("control.sock"));
    sink["instance"]["lock_path"] = path(&directory.join("instance.lock"));
    sink["mapdns"]["auto_resolv_conf_path"] = path(resolver);
    sink["logging"]["format"] = "json".into();
    (source, sink)
}
