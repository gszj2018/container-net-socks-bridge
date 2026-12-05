use std::process::Child;
use std::time::{Duration, Instant};

#[cfg(all(feature = "sink", feature = "test-kit"))]
use container_net_socks_bridge::test_kit::support::process::{sink::kill_on_parent_death, test_command};
use rustix::io::Errno;

pub struct TestProcess(pub Child);

impl Drop for TestProcess {
    fn drop(&mut self) {
        match self.0.try_wait() {
            Ok(Some(_)) => return,
            Err(error) if error.raw_os_error() == Some(Errno::CHILD.raw_os_error()) => return,
            _ => (),
        }
        let _ = self.0.kill();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        eprintln!("test child {} was not reaped within cleanup budget", self.0.id());
    }
}

impl TestProcess {
    pub fn wait_for_exit(&mut self, expected_code: i32, limit: Duration) {
        wait_for_exit(&mut self.0, expected_code, limit);
    }
}

pub fn wait_for_exit(child: &mut Child, expected_code: i32, limit: Duration) {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(
                status.code(),
                Some(expected_code),
                "isolated process test failed: {status}"
            );
            return;
        }
        assert!(Instant::now() < deadline, "isolated process test timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(all(feature = "sink", feature = "test-kit"))]
pub fn isolated_exit_test(name: &str) -> tempfile::TempDir {
    let sandbox = tempfile::tempdir().unwrap();
    let mut command = test_command(std::path::Path::new(env!("CARGO_BIN_EXE_cnet-sbr")), name, None);
    command.env("CNET_SBR_TEST_SANDBOX", sandbox.path());
    kill_on_parent_death(&mut command);
    let mut child = TestProcess(command.spawn().unwrap());
    child.wait_for_exit(1, Duration::from_secs(20));
    sandbox
}
