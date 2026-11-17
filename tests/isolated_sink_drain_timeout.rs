use std::fs::File;

use support::process::isolated_exit_test;
use support::worker::exercise_drain_timeout;

pub mod support;

#[test]
fn drain_timeout_removes_socket_and_exits_process() {
    if let Some(directory) = isolated_exit_test(
        "drain_timeout_removes_socket_and_exits_process",
        exercise_drain_timeout(false),
    ) {
        assert!(!directory.path().join("control.sock").exists());
        let lock = File::options()
            .read(true)
            .write(true)
            .open(directory.path().join("instance.lock"))
            .unwrap();
        lock.try_lock().unwrap();
    }
}
