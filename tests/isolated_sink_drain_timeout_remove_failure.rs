use std::fs::File;

use support::process::isolated_exit_test;

pub mod support;

#[test]
fn drain_timeout_exits_even_when_socket_removal_fails() {
    let directory = isolated_exit_test("drain_timeout_exits_even_when_socket_removal_fails");
    assert!(directory.path().join("control.sock").is_dir());
    let lock = File::options()
        .read(true)
        .write(true)
        .open(directory.path().join("instance.lock"))
        .unwrap();
    lock.try_lock().unwrap();
}
