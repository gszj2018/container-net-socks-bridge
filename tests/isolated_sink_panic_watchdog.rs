use std::fs::File;
use std::os::unix::fs::FileTypeExt;

use support::process::isolated_exit_test;

pub mod support;

#[test]
fn panic_watchdog_terminates_at_the_configured_shared_threshold() {
    for case in [
        "panic_watchdog_exits_on_first_panic",
        "panic_watchdog_shares_threshold_across_runtimes",
    ] {
        let directory = isolated_exit_test(case);
        assert!(directory.path().join("below-threshold").is_file());
        assert!(
            std::fs::symlink_metadata(directory.path().join("control.sock"))
                .unwrap()
                .file_type()
                .is_socket()
        );
        let lock = File::options()
            .read(true)
            .write(true)
            .open(directory.path().join("instance.lock"))
            .unwrap();
        lock.try_lock().unwrap();
    }
}
