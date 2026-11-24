use std::io::{Read, Write};

use super::super::engine::EngineConfig;
use super::config_stdin;
use crate::sink::{config::SinkConfig, mapdns};
use crate::unit_test_kit::support::parse;

fn worker_yaml(config: &SinkConfig) -> String {
    let offer = mapdns::offer(config, "test-worker".into(), 0).unwrap();
    EngineConfig::new(config, &offer, 1500).yaml().unwrap()
}

#[test]
fn configuration_stdin_is_rewound_and_sealed() {
    use rustix::fs::{SealFlags, fcntl_get_seals};
    use rustix::io::{Errno, FdFlags, fcntl_getfd};

    let expected = worker_yaml(&parse("").unwrap());
    let mut file = config_stdin(&expected).unwrap();
    assert!(fcntl_getfd(&file).unwrap().contains(FdFlags::CLOEXEC));
    assert!(fcntl_get_seals(&file).unwrap().contains(SealFlags::SEAL));
    assert_eq!(
        file.write(b"modified").unwrap_err().raw_os_error(),
        Some(Errno::PERM.raw_os_error())
    );
    let len = expected.len() as u64;
    for len in [len - 1, len + 1] {
        assert_eq!(
            file.set_len(len).unwrap_err().raw_os_error(),
            Some(Errno::PERM.raw_os_error())
        );
    }
    let mut received = String::new();
    file.read_to_string(&mut received).unwrap();
    assert_eq!(received, expected);
}
